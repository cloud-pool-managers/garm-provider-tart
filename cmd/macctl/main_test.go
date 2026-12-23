package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRenderPlist(t *testing.T) {
	s, err := RenderPlist("net.x.tunnel", "/Users/g/.t/key", "/Users/g/.t/kh", "tun@host.example", "/Users/g/.t/log", 2222)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<string>127.0.0.1:2222:127.0.0.1:22</string>", "<string>tun@host.example</string>", "UserKnownHostsFile=/Users/g/.t/kh", "<string>/Users/g/.t/key</string>"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q", want)
		}
	}
	bad := [][5]string{
		{"a b", "/k", "/k", "u@h", "/l"},
		{"a", "k", "/k", "u@h", "/l"},
		{"a", "/k", "/k;x", "u@h", "/l"},
		{"a", "/k", "/k", "u@h -o ProxyCommand=x", "/l"},
		{"a", "/k", "/k", "u@h", "/l<"},
	}
	for _, b := range bad {
		if _, err := RenderPlist(b[0], b[1], b[2], b[3], b[4], 2222); err == nil {
			t.Errorf("accepted %v", b)
		}
	}
	for _, p := range []int{0, 22, 70000} {
		if _, err := RenderPlist("a", "/k", "/k", "u@h", "/l", p); err == nil {
			t.Errorf("accepted port %d", p)
		}
	}
}

func TestAuthLine(t *testing.T) {
	got, err := AuthLine("ssh-ed25519 AAAAC3Nz comment here\n", []string{"127.0.0.1", "::1"})
	if err != nil || got != "from=\"127.0.0.1,::1\",restrict ssh-ed25519 AAAAC3Nz comment here\n" {
		t.Fatalf("%q %v", got, err)
	}
	for _, p := range []string{"ssh-rsa AAAA", "ssh-ed25519 AAAA\nssh-ed25519 BBBB", "command=\"x\" ssh-ed25519 AAAA", ""} {
		if _, err := AuthLine(p, []string{"127.0.0.1"}); err == nil {
			t.Errorf("accepted %q", p)
		}
	}
	if _, err := AuthLine("ssh-ed25519 AAAA", nil); err == nil {
		t.Error("accepted no --from")
	}
	if _, err := AuthLine("ssh-ed25519 AAAA", []string{`1.2.3.4",command="x`}); err == nil {
		t.Error("accepted injection in --from")
	}
}

func TestMergeHostConfig(t *testing.T) {
	p := t.TempDir() + "/ak"
	for i, want := range []bool{true, false} {
		added, err := MergeLine(p, "from=\"::1\",restrict ssh-ed25519 AAAA\n")
		if err != nil || added != want {
			t.Fatalf("round %d: %v %v", i, added, err)
		}
	}
	if err := os.WriteFile(p, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := MergeLine(p, "x"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "other\nx\n" {
		t.Fatalf("%q", b)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	if s, err := HostLine("ssh-ed25519 AAAA root@mac\n", 2222); err != nil || s != "[127.0.0.1]:2222 ssh-ed25519 AAAA\n" {
		t.Fatalf("%q %v", s, err)
	}
	for _, b := range []string{"ssh-rsa AAAA", "ssh-ed25519", "ssh-ed25519 AAAA\nssh-ed25519 BBBB\n"} {
		if _, err := HostLine(b, 2222); err == nil {
			t.Errorf("accepted %q", b)
		}
	}
	img := "ghcr.io/o/i@sha256:" + strings.Repeat("0", 64)
	if s, err := ProviderConfig("garmtart", img, 2222); err != nil || !strings.Contains(s, `base_image = "`+img+`"`) {
		t.Fatalf("%q %v", s, err)
	}
	for _, c := range [][2]string{{"a b", img}, {"u", "ghcr.io/o/i:latest"}, {"u", "x\"\n" + img}} {
		if _, err := ProviderConfig(c[0], c[1], 2222); err == nil {
			t.Errorf("accepted %v", c)
		}
	}
}

func TestAgentState(t *testing.T) {
	dump := "gui/501/x = {\n\tstate = running\n\targuments = {\n\t\tsecret@host\n\t}\n\truns = 3\n\tpid = 9\n\tlast exit code = 255\n\tresource coalition = {\n\t\tstate = active\n\t}\n}\n"
	got := AgentState(dump)
	if got != "state = running\nruns = 3\npid = 9\nlast exit code = 255\n" || strings.Contains(got, "secret") {
		t.Fatalf("%q", got)
	}
	if AgentState("") != "no agent state found\n" {
		t.Fatal("empty dump")
	}
}

func TestResolve(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			w.Write([]byte(`{"token":"t"}`))
		case r.URL.Path == "/v2/o/img/manifests/v1" && r.Header.Get("Authorization") == "Bearer t" && r.Method == "HEAD":
			w.Header().Set("Docker-Content-Digest", digest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	got, err := Resolve(context.Background(), srv.Client(), "http", host+"/o/img:v1")
	if err != nil || got != host+"/o/img@"+digest {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := Resolve(context.Background(), srv.Client(), "http", host+"/o/img:nope"); err == nil {
		t.Error("missing tag accepted")
	}
	if _, err := Resolve(context.Background(), srv.Client(), "http", host+"/o/img@"+digest); err == nil {
		t.Error("digest ref accepted")
	}
}

func TestRootCmd(t *testing.T) {
	var out, errb bytes.Buffer
	c := RootCmd()
	c.SetOut(&out)
	c.SetErr(&errb)
	c.SetArgs([]string{"plist", "--key", "/k", "--known-hosts", "/h", "--target", "u@h.example", "--log", "/l"})
	if err := c.Execute(); err != nil || !strings.Contains(out.String(), "net.garm-ci.tunnel") {
		t.Fatalf("%v %q", err, out.String())
	}
	c = RootCmd()
	c.SetOut(&out)
	c.SetErr(&errb)
	c.SetArgs([]string{"authline", "--pubkey", "/nonexistent", "--from", "127.0.0.1"})
	if err := c.Execute(); err == nil {
		t.Fatal("missing file accepted")
	}
}

func wantErr(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Fatalf("want error containing %q, got %v", sub, err)
	}
}

func TestErrorPaths(t *testing.T) {
	dir := t.TempDir()
	_, err := MergeLine(dir, "x")
	wantErr(t, err, "is a directory")
	if strings.Contains(err.Error(), "rename") {
		t.Fatalf("read error not reported before writing: %v", err)
	}
	_, err = MergeLine(dir+"/missing/dir/ak", "x")
	wantErr(t, err, "open "+dir+"/missing/dir/ak.tmp")
	_, err = HostLine("ssh-ed25519 AAAA", 80)
	wantErr(t, err, "outside 1024..65535")
	_, err = HostLine("ssh-ed25519 AAAA", 70000)
	wantErr(t, err, "outside 1024..65535")
	img := "ghcr.io/o/i@sha256:" + strings.Repeat("0", 64)
	_, err = ProviderConfig("u", img, 80)
	wantErr(t, err, "outside 1024..65535")
	_, err = ProviderConfig("u", img, 70000)
	wantErr(t, err, "outside 1024..65535")
}

func TestResolveErrors(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	var mode atomic.Value
	mode.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mode := mode.Load().(string)
		switch {
		case r.URL.Path == "/token" && mode == "token500":
			http.Error(w, "no", 500)
		case r.URL.Path == "/token" && mode == "tokenempty":
			w.Write([]byte(`{"token":""}`))
		case r.URL.Path == "/token" && mode == "tokenjunk":
			w.Write([]byte(`not json`))
		case r.URL.Path == "/token":
			w.Write([]byte(`{"token":"t"}`))
		case mode == "manifest404":
			http.NotFound(w, r)
		case mode == "baddigest":
			w.Header().Set("Docker-Content-Digest", "sha256:zz")
		default:
			w.Header().Set("Docker-Content-Digest", digest)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	ref := host + "/o/img:v1"
	ctx := context.Background()
	for m, sub := range map[string]string{
		"token500": "token: HTTP 500", "tokenempty": "no token", "tokenjunk": "no token",
		"manifest404": "manifest: HTTP 404", "baddigest": "bad digest header",
	} {
		mode.Store(m)
		_, err := Resolve(ctx, srv.Client(), "http", ref)
		wantErr(t, err, sub)
	}
	mode.Store("")
	if got, err := Resolve(ctx, srv.Client(), "http", ref); err != nil || got != host+"/o/img@"+digest {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := Resolve(ctx, srv.Client(), "http", host+"/o/img"); err != nil || got != host+"/o/img@"+digest {
		t.Fatalf("default tag: %q %v", got, err)
	}
	_, err := Resolve(ctx, srv.Client(), "http", "not a ref")
	wantErr(t, err, "must be host/path")
	_, err = Resolve(ctx, srv.Client(), "http", host+"/o/img@"+digest)
	wantErr(t, err, "must be host/path")
	//lint:ignore SA1012 a nil context makes request construction fail, which is the path under test
	_, err = Resolve(nil, srv.Client(), "http", ref) //nolint:staticcheck
	wantErr(t, err, "nil Context")
	srv.Close()
	_, err = Resolve(ctx, srv.Client(), "http", ref)
	wantErr(t, err, "connection refused")
}

type failHead struct{ rt http.RoundTripper }

func (f failHead) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == "HEAD" {
		return nil, errors.New("head refused")
	}
	return f.rt.RoundTrip(r)
}

func TestResolveManifestTransport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"token":"t"}`))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	c := &http.Client{Transport: failHead{http.DefaultTransport}}
	_, err := Resolve(context.Background(), c, "http", host+"/o/img:v1")
	wantErr(t, err, "head refused")
}

func TestCommandErrors(t *testing.T) {
	dir := t.TempDir()
	pub := dir + "/pub"
	if err := os.WriteFile(pub, []byte("ssh-ed25519 AAAA c\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := dir + "/bad"
	if err := os.WriteFile(bad, []byte("ssh-rsa AAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		c := RootCmd()
		c.SetOut(&out)
		c.SetErr(&out)
		c.SetArgs(args)
		err := c.Execute()
		return out.String(), err
	}
	_, err := run("plist", "--key", "relative", "--known-hosts", "/h", "--target", "u@h.example", "--log", "/l")
	wantErr(t, err, "")
	_, err = run("authline", "--pubkey", dir+"/none", "--from", "127.0.0.1")
	wantErr(t, err, "no such file")
	_, err = run("authline", "--pubkey", bad, "--from", "127.0.0.1")
	wantErr(t, err, "exactly one ssh-ed25519")
	_, err = run("authline", "--pubkey", pub, "--from", "127.0.0.1", "--merge", dir)
	if err == nil {
		t.Fatal("merge into a directory accepted")
	}
	out, err := run("authline", "--pubkey", pub, "--from", "127.0.0.1", "--merge", dir+"/ak")
	if err != nil || !strings.Contains(out, "added=true") {
		t.Fatalf("%q %v", out, err)
	}
	_, err = run("resolve", "not a ref")
	wantErr(t, err, "must be host/path")
	_, err = run("hostline", "--pubkey", dir+"/none")
	wantErr(t, err, "no such file")
	_, err = run("hostline", "--pubkey", bad)
	wantErr(t, err, "exactly one ssh-ed25519")
	out, err = run("hostline", "--pubkey", pub, "--port", "2222")
	if err != nil || out != "[127.0.0.1]:2222 ssh-ed25519 AAAA\n" {
		t.Fatalf("%q %v", out, err)
	}
	_, err = run("config", "--user", "u", "--image", "ghcr.io/o/i:latest")
	wantErr(t, err, "pinned by digest")
	_, err = run("agentstate", dir+"/none")
	wantErr(t, err, "no such file")
}

func TestMergeRefusesSameKeyWithOtherOptions(t *testing.T) {
	p := t.TempDir() + "/ak"
	if err := os.WriteFile(p, []byte("ssh-ed25519 AAAA old comment\nother\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := MergeLine(p, "from=\"::1\",restrict ssh-ed25519 AAAA\n")
	wantErr(t, err, "different options")
	if b, _ := os.ReadFile(p); string(b) != "ssh-ed25519 AAAA old comment\nother\n" {
		t.Fatalf("file changed: %q", b)
	}
	added, err := MergeLine(p, "from=\"::1\",restrict ssh-ed25519 BBBB\n")
	if err != nil || !added {
		t.Fatalf("other key refused: %v %v", added, err)
	}
	if lastKeyBlob("no key here") != "" || lastKeyBlob("ssh-ed25519") != "" {
		t.Fatal("blob invented")
	}
}

func TestHTTPSOnly(t *testing.T) {
	mk := func(u string) *http.Request { r, _ := http.NewRequest("GET", u, nil); return r }
	wantErr(t, httpsOnly(mk("http://x/"), nil), "refusing redirect")
	if err := httpsOnly(mk("https://x/"), nil); err != nil {
		t.Fatal(err)
	}
	wantErr(t, httpsOnly(mk("https://x/"), make([]*http.Request, 5)), "too many")
	if err := httpsOnly(mk("https://x/"), make([]*http.Request, 4)); err != nil {
		t.Fatal(err)
	}
}
