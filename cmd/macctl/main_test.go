package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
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
		case r.URL.Path == "/auth/tok":
			// a realm that is not /token, with a service and a scope
			if r.URL.Query().Get("service") != "reg" || r.URL.Query().Get("scope") != "repository:o/img:pull" {
				http.Error(w, "bad query "+r.URL.RawQuery, 400)
				return
			}
			w.Write([]byte(`{"access_token":"t"}`))
		case r.URL.Path == "/v2/o/img/manifests/v1" && r.Method == "HEAD" && r.Header.Get("Authorization") == "Bearer t":
			w.Header().Set("Docker-Content-Digest", digest)
		case r.URL.Path == "/v2/o/img/manifests/v1" && r.Method == "HEAD":
			w.Header().Set("Www-Authenticate", `Bearer realm="`+srv.URL+`/auth/tok",service="reg",scope="repository:o/img:pull"`)
			w.WriteHeader(401)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	// a registry that needs no token is answered directly
	open := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Docker-Content-Digest", digest)
	}))
	defer open.Close()
	oh := strings.TrimPrefix(open.URL, "http://")
	if got, err := Resolve(context.Background(), open.Client(), "http", oh+"/o/img:v1"); err != nil || got != oh+"/o/img@"+digest {
		t.Fatalf("open registry: %q %v", got, err)
	}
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
	wantErr(t, err, "no such file")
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
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		case mode == "nochallenge" && r.Header.Get("Authorization") == "":
			w.WriteHeader(401)
		case mode == "httprealm" && r.Header.Get("Authorization") == "":
			w.Header().Set("Www-Authenticate", `Bearer realm="https://`+r.Host+`/token"`)
			w.WriteHeader(401)
		case mode == "baddigest":
			w.Header().Set("Docker-Content-Digest", "sha256:zz")
		case r.Header.Get("Authorization") == "":
			w.Header().Set("Www-Authenticate", `Bearer realm="`+srv.URL+`/token",service="s"`)
			w.WriteHeader(401)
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
		"nochallenge": "no Bearer challenge", "httprealm": "unusable realm",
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

func TestResolveSecondHeadFails(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			w.Write([]byte(`{"token":"t"}`))
			return
		}
		w.Header().Set("Www-Authenticate", `Bearer realm="`+srv.URL+`/token"`)
		w.WriteHeader(401)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	_, err := Resolve(context.Background(), srv.Client(), "http", host+"/o/img:v1")
	wantErr(t, err, "manifest: HTTP 401")
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestResolveTransportFailures breaks, in turn, the token GET and the second
// (authenticated) HEAD at the transport level.
func TestResolveTransportFailures(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			w.Write([]byte(`{"token":"t"}`))
			return
		}
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("Www-Authenticate", `Bearer realm="`+srv.URL+`/token"`)
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Docker-Content-Digest", "sha256:"+strings.Repeat("ab", 32))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	ref := host + "/o/img:v1"
	c := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/token" {
			return nil, errors.New("token transport refused")
		}
		return http.DefaultTransport.RoundTrip(r)
	})}
	_, err := Resolve(context.Background(), c, "http", ref)
	wantErr(t, err, "token transport refused")

	c = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "" {
			return nil, errors.New("authenticated head refused")
		}
		return http.DefaultTransport.RoundTrip(r)
	})}
	_, err = Resolve(context.Background(), c, "http", ref)
	wantErr(t, err, "authenticated head refused")
}

func TestMergeLineFailedRename(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/ak"
	old := rename
	rename = func(string, string) error { return errors.New("rename refused") }
	defer func() { rename = old }()
	added, err := MergeLine(p, "x\n")
	wantErr(t, err, "rename refused")
	if added {
		t.Error("reported added although the write failed")
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 0 {
		t.Errorf("temp file left behind: %v", ents)
	}
}

func TestParseBearerChallenge(t *testing.T) {
	r, s, sc, ok := parseBearerChallenge(`Bearer realm="https://a.example/t",service="x y",scope="repository:o/i:pull,push"`)
	if !ok || r != "https://a.example/t" || s != "x y" || sc != "repository:o/i:pull,push" {
		t.Fatalf("%q %q %q %v", r, s, sc, ok)
	}
	for _, h := range []string{"", "Basic realm=\"x\"", `Basic a="b",realm="https://x/t"`, "Bearer service=\"x\"", "Bearer"} {
		if _, _, _, ok := parseBearerChallenge(h); ok {
			t.Errorf("accepted %q", h)
		}
	}
	for _, realm := range []string{"http://x/t", "https:///t", "https://u:p@x/t", "::bad"} {
		if _, err := tokenURL(realm, "", "s", "https"); err == nil {
			t.Errorf("realm %q accepted", realm)
		}
	}
}

func TestBearerSchemeCaseAndSeveralChallenges(t *testing.T) {
	if r, _, _, ok := parseBearerChallenge(`bearer realm="https://a/t"`); !ok || r != "https://a/t" {
		t.Fatalf("lower-case scheme refused: %q %v", r, ok)
	}
	digest := "sha256:" + strings.Repeat("ab", 32)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			w.Write([]byte(`{"token":"t"}`))
		case r.Header.Get("Authorization") == "":
			w.Header().Add("Www-Authenticate", `Basic realm="x"`)
			w.Header().Add("Www-Authenticate", `Bearer realm="`+srv.URL+`/token"`)
			w.WriteHeader(401)
		default:
			w.Header().Set("Docker-Content-Digest", digest)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	if got, err := Resolve(context.Background(), srv.Client(), "http", host+"/o/i:v"); err != nil || got != host+"/o/i@"+digest {
		t.Fatalf("%q %v", got, err)
	}
}

func TestTokenRedirectNotFollowed(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.Write([]byte(`{"token":"t"}`))
	}))
	defer other.Close()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
		default:
			w.Header().Set("Www-Authenticate", `Bearer realm="`+srv.URL+`/token"`)
			w.WriteHeader(401)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	_, err := Resolve(context.Background(), srv.Client(), "http", host+"/o/i:v")
	wantErr(t, err, "token: HTTP 302")
	if hit {
		t.Fatal("the token request followed a redirect")
	}
}

// keyID decodes padded base64, then unpadded, and falls back to the text.
func TestKeyIDDecodeFallbacks(t *testing.T) {
	for line, want := range map[string]string{
		"ssh-ed25519 QUJDRA==": "ABCD", // padded: the first decoder
		"ssh-ed25519 QUJDRA":   "ABCD", // unpadded: the second decoder
		"ssh-ed25519 !!!":      "!!!",  // neither: the text itself
		"ssh-rsa QUJDRA==":     "",     // not an ed25519 key
	} {
		if got := keyID(line); got != want {
			t.Errorf("keyID(%q) = %q, want %q", line, got, want)
		}
	}
}

func TestMergeKeyEquivalences(t *testing.T) {
	// each existing line holds the same key as AAAA under another spelling
	for _, existing := range []string{
		"ssh-ed25519 AAAA\r",
		"ssh-ed25519 AA\vAA",
		`a\"b ssh-ed25519 AAAA`,
		"ssh-ed25519 AAAA\t\tcomment",
	} {
		p := t.TempDir() + "/ak"
		if err := os.WriteFile(p, []byte(existing+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := MergeLine(p, "from=\"::1\",restrict ssh-ed25519 AAAA\n")
		wantErr(t, err, "different options")
	}
}

func TestMergeLineTempNameNotReused(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/ak"
	victim := dir + "/victim"
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	// the old fixed name, planted as a symlink to another file
	if err := os.Symlink(victim, p+".tmp"); err != nil {
		t.Fatal(err)
	}
	if _, err := MergeLine(p, "x\n"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("a symlink was followed: %q", b)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".tmp") && e.Name() != "ak.tmp" {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
	// a pre-existing laxer mode is not kept
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := MergeLine(p, "y\n"); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
}

func TestLastKeyBlobParsesOptions(t *testing.T) {
	for line, want := range map[string]string{
		`ssh-ed25519 AAAA c`:                                        "AAAA",
		`from="::1",restrict ssh-ed25519 AAAA`:                      "AAAA",
		`command="echo ssh-ed25519 ZZZZ",restrict ssh-ed25519 AAAA`: "AAAA",
		`command="a \" ssh-ed25519 ZZZZ" ssh-ed25519 AAAA`:          "AAAA",
		`restrict ssh-rsa BBBB ssh-ed25519 ZZZZ`:                    "",
		`ssh-rsa BBBB comment ssh-ed25519 ZZZZ`:                     "",
		`command="x ssh-ed25519 ZZZZ"`:                              "",
		`# ssh-ed25519 AAAA`:                                        "",
		"\tssh-ed25519\t AAAA":                                      "AAAA",
		// shape 1: CRLF line ending, no comment
		"ssh-ed25519 AAAA\r": "AAAA",
		// shape 2: OpenSSH protects a quote after ANY backslash, so the second
		// backslash here shields the closing quote: the options never end, and
		// sshd reads no key (a parser letting \\ escape a backslash saw AAAA)
		`command="a\\" ssh-ed25519 AAAA`: "",
		// ... and a backslash-quote outside quotes does not open a quote
		`a\"b ssh-ed25519 AAAA`: "AAAA",
		// shape 3: whitespace other than blank/tab inside the blob is ignored
		"ssh-ed25519 AA\vAA": "AAAA",
		// an unterminated quote hides everything
		`command="x ssh-ed25519 AAAA`: "",
	} {
		if got := lastKeyBlob(line); got != want {
			t.Errorf("%q: got %q want %q", line, got, want)
		}
	}
}

func TestMergeNotFooledByQuotedOption(t *testing.T) {
	p := t.TempDir() + "/ak"
	// the quoted option text must not hide the real, unrestricted key AAAA
	if err := os.WriteFile(p, []byte(`command="echo ssh-ed25519 ZZZZ" ssh-ed25519 AAAA`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := MergeLine(p, "from=\"::1\",restrict ssh-ed25519 AAAA\n")
	wantErr(t, err, "different options")
}

// parseArgs extracts ProgramArguments from a rendered plist.
func parseArgs(t *testing.T, s string) []string {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(s))
	var args []string
	inArr, afterKey := false, false
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		switch e := tok.(type) {
		case xml.StartElement:
			if e.Name.Local == "array" && afterKey {
				inArr = true
			}
			if e.Name.Local == "string" && inArr {
				var v string
				if err := d.DecodeElement(&v, &e); err != nil {
					t.Fatal(err)
				}
				args = append(args, v)
			}
		case xml.EndElement:
			if e.Name.Local == "array" {
				inArr = false
			}
		case xml.CharData:
			if s := strings.TrimSpace(string(e)); s != "" {
				afterKey = s == "ProgramArguments"
			}
		}
	}
	return args
}

func TestPlistIsolatedFromSSHConfig(t *testing.T) {
	s, err := RenderPlist("net.x.tunnel", "/Users/g/.t/key", "/Users/g/.t/kh", "tun@host.example", "/Users/g/.t/log", 2222)
	if err != nil {
		t.Fatal(err)
	}
	args := parseArgs(t, s)
	if len(args) == 0 {
		t.Fatal("no ProgramArguments parsed")
	}
	j := strings.Join(args, "\x00")
	for _, want := range []string{"-F\x00/dev/null", "GlobalKnownHostsFile=/dev/null", "UserKnownHostsFile=/Users/g/.t/kh"} {
		if !strings.Contains(j, want) {
			t.Errorf("missing %q in %q", want, args)
		}
	}
	// The Taskfile reads the tunnel target as the LAST ProgramArguments entry
	// (count - 1): ssh takes the destination last, so no index is hard-coded.
	if args[len(args)-1] != "tun@host.example" || args[0] != "/usr/bin/ssh" {
		t.Fatalf("target is not last: %q", args)
	}
	tf, err := os.ReadFile("../../Taskfile.yml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(tf), "ProgramArguments.2") {
		t.Error("Taskfile hard-codes a ProgramArguments index")
	}
	if !strings.Contains(string(tf), "ProgramArguments.$((n-1))") {
		t.Error("Taskfile no longer reads the last ProgramArguments entry")
	}
}

func FuzzAuthLine(f *testing.F) {
	f.Add("ssh-ed25519 AAAA c", "127.0.0.1")
	f.Add("ssh-ed25519 AAAA\nssh-ed25519 BBBB", "::1")
	f.Add("ssh-ed25519 AAAA", `1.2.3.4",command="x`)
	f.Fuzz(func(t *testing.T, pub, from string) {
		got, err := AuthLine(pub, []string{from})
		if err != nil {
			return
		}
		if strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, "\n") || !strings.HasPrefix(got, `from="`+from+`",restrict ssh-ed25519 `) {
			t.Fatalf("bad line %q", got)
		}
		if lastKeyBlob(got) == "" {
			t.Fatalf("no key blob in %q", got)
		}
	})
}

func FuzzHostLine(f *testing.F) {
	f.Add("ssh-ed25519 AAAA root@mac\n", 2222)
	f.Add("ssh-ed25519 AAAA\nssh-ed25519 BBBB", 80)
	f.Fuzz(func(t *testing.T, pub string, port int) {
		got, err := HostLine(pub, port)
		if err == nil && (strings.Count(got, "\n") != 1 || !strings.HasPrefix(got, "[127.0.0.1]:")) {
			t.Fatalf("bad line %q", got)
		}
	})
}

// FuzzRenderPlist also acts as a tripwire: the exact option count below must be
// raised on purpose whenever the template gains or loses an -o option.
func FuzzRenderPlist(f *testing.F) {
	f.Add("net.x.t", "/k", "/h", "u@h.example", "/l", 2222)
	f.Add("a", "/k&<", "/h", "u@h -o ProxyCommand=x", "/l", 80)
	f.Fuzz(func(t *testing.T, label, key, kh, target, log string, port int) {
		s, err := RenderPlist(label, key, kh, target, log, port)
		if err != nil {
			return
		}
		args := parseArgs(t, s)
		if len(args) == 0 || args[len(args)-1] != target || args[0] != "/usr/bin/ssh" {
			t.Fatalf("target not last or program changed: %q", args)
		}
		var n int
		for _, a := range args {
			if a == "-o" {
				n++
			}
		}
		if n != 8 {
			t.Fatalf("option count changed (injection?): %q", args)
		}
	})
}

func FuzzAgentState(f *testing.F) {
	f.Add("\tstate = running\n\targuments = {\n\t\tsecret@host\n\t}\n\truns = 3\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, dump string) {
		got := AgentState(dump)
		if got != "no agent state found\n" {
			for _, l := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
				if !strings.HasPrefix(l, "state = ") && !strings.HasPrefix(l, "runs = ") && !strings.HasPrefix(l, "pid = ") && !strings.HasPrefix(l, "last exit code = ") {
					t.Fatalf("foreign line %q", l)
				}
			}
		}
	})
}

func FuzzParseBearerChallenge(f *testing.F) {
	f.Add(`Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:o/i:pull"`)
	f.Add(`Bearer realm="`)
	f.Add("Basic x")
	f.Fuzz(func(t *testing.T, h string) {
		realm, _, _, ok := parseBearerChallenge(h)
		if ok != (realm != "") {
			t.Fatalf("ok=%v realm=%q", ok, realm)
		}
		if ok {
			if u, err := tokenURL(realm, "s", "x", "https"); err == nil && !strings.HasPrefix(u, "https://") {
				t.Fatalf("non-https token URL %q", u)
			}
		}
	})
}

// FuzzResolveDigest drives the manifest digest check of Resolve with an
// arbitrary Docker-Content-Digest header.
func FuzzResolveDigest(f *testing.F) {
	f.Add("sha256:" + strings.Repeat("ab", 32))
	f.Add("sha256:zz")
	f.Add("")
	f.Fuzz(func(t *testing.T, d string) {
		if strings.ContainsAny(d, "\r\n\x00") {
			t.Skip()
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header()["Docker-Content-Digest"] = []string{d}
		}))
		defer srv.Close()
		host := strings.TrimPrefix(srv.URL, "http://")
		got, err := Resolve(context.Background(), srv.Client(), "http", host+"/o/i:v")
		if err == nil {
			if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(d) {
				t.Fatalf("pinned %q for malformed header %q", got, d)
			}
			if got != host+"/o/i@"+d {
				t.Fatalf("pinned %q for header %q", got, d)
			}
		}
	})
}

// FuzzResolveToken feeds arbitrary bytes as the token endpoint's answer: Resolve
// pins only after a 200 answer, and never panics.
func FuzzResolveToken(f *testing.F) {
	f.Add(`{"token":"t"}`, 200)
	f.Add(`{"access_token":"a"}`, 200)
	f.Add(`{"token":""}`, 200)
	f.Add(`[`, 200)
	f.Add(``, 302)
	f.Fuzz(func(t *testing.T, body string, status int) {
		if status < 200 || status > 599 || status == 204 || status == 304 {
			t.Skip()
		}
		digest := "sha256:" + strings.Repeat("ab", 32)
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/token":
				w.WriteHeader(status)
				w.Write([]byte(body))
			case r.Header.Get("Authorization") == "":
				w.Header().Set("Www-Authenticate", `Bearer realm="`+srv.URL+`/token"`)
				w.WriteHeader(401)
			default:
				w.Header().Set("Docker-Content-Digest", digest)
			}
		}))
		defer srv.Close()
		host := strings.TrimPrefix(srv.URL, "http://")
		got, err := Resolve(context.Background(), srv.Client(), "http", host+"/o/i:v")
		if err == nil && (status != 200 || got != host+"/o/i@"+digest) {
			t.Fatalf("pinned %q after token answer %d %q", got, status, body)
		}
	})
}

// FuzzReRef drives the image reference parser: whatever it accepts has a host,
// a repository and a tag free of anything that could alter the request URL.
func FuzzReRef(f *testing.F) {
	f.Add("ghcr.io/o/i:v1")
	f.Add("localhost:5000/a/b")
	f.Add("docker.io/library/x:y")
	f.Add("h/a b")
	f.Add("h/../x?y#z")
	f.Fuzz(func(t *testing.T, ref string) {
		m := reRef.FindStringSubmatch(ref)
		if m == nil {
			return
		}
		for _, p := range m[1:] {
			if strings.ContainsAny(p, " \t\r\n?#@\\\"'<>%") {
				t.Fatalf("part %q of %q can alter the URL", p, ref)
			}
		}
		if m[1] == "" || m[2] == "" {
			t.Fatalf("empty host or repo in %q", ref)
		}
	})
}

// FuzzLastKeyBlob builds <name>="<value>" options (a quote inside the value is
// written \", as sshd(8) allows), then ssh-ed25519 <blob>: the blob must come
// back whatever text the value holds, including blanks and a key line.
func FuzzLastKeyBlob(f *testing.F) {
	f.Add("command", `echo ssh-ed25519 ZZZZ`, "AAAAC3NzaC1lZDI1NTE5AAAAIA")
	f.Add("from", `a " b`, "AAAA")
	f.Add("x", "", "AAAA")
	f.Fuzz(func(t *testing.T, name, value, blob string) {
		if name == "" || strings.ContainsAny(name+blob, " \t\r\n\v\f\x00\"\\#=") || blob == "" ||
			strings.ContainsAny(value, "\r\n\x00\\") || isKeyType(name) {
			t.Skip()
		}
		opts := name + `="` + strings.ReplaceAll(value, `"`, `\"`) + `"`
		line := opts + " ssh-ed25519 " + blob + " ssh-ed25519 ZZZZ"
		if got := lastKeyBlob(line); got != blob {
			t.Fatalf("%q: got %q want %q", line, got, blob)
		}
		if got := lastKeyBlob(line + "\r"); got != blob {
			t.Fatalf("CRLF %q: got %q want %q", line, got, blob)
		}
	})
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
