// Command macctl renders the files and resolves the pins that the garm:mac:*
// Taskfile tasks need to prepare a Mac as a GARM macOS runner host. The
// Taskfile only invokes programs; every piece of logic lives here.
//
//	macctl plist     render the reverse-tunnel LaunchAgent
//	macctl authline  render a restricted authorized_keys line
//	macctl resolve   pin an image reference by digest
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
	"time"

	"github.com/go-hamadryad/hamadryad/cobra"
)

var osExit = os.Exit

var (
	reWord   = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	rePath   = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	reTarget = regexp.MustCompile(`^[a-z_][a-z0-9_-]*@[A-Za-z0-9.-]+$`)
	reFrom   = regexp.MustCompile(`^[0-9A-Fa-f.:/]+$`)
	rePub    = regexp.MustCompile(`^ssh-ed25519 [A-Za-z0-9+/]+={0,2}( [ -~]*)?$`)
	reRef    = regexp.MustCompile(`^([a-z0-9.-]+(?::[0-9]+)?)/([a-z0-9._/-]+?)(?::([A-Za-z0-9._-]+))?$`)
)

const plistTmpl = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{{.Label}}</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/bin/ssh</string>
		<string>-N</string>
		<string>-T</string>
		<string>-F</string>
		<string>/dev/null</string>
		<string>-i</string>
		<string>{{.Key}}</string>
		<string>-o</string>
		<string>IdentitiesOnly=yes</string>
		<string>-o</string>
		<string>BatchMode=yes</string>
		<string>-o</string>
		<string>UserKnownHostsFile={{.KnownHosts}}</string>
		<string>-o</string>
		<string>GlobalKnownHostsFile=/dev/null</string>
		<string>-o</string>
		<string>StrictHostKeyChecking=yes</string>
		<string>-o</string>
		<string>ExitOnForwardFailure=yes</string>
		<string>-o</string>
		<string>ServerAliveInterval=30</string>
		<string>-o</string>
		<string>ServerAliveCountMax=3</string>
		<string>-R</string>
		<string>127.0.0.1:{{.Port}}:127.0.0.1:22</string>
		<string>{{.Target}}</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>30</integer>
	<key>StandardErrorPath</key>
	<string>{{.Log}}</string>
</dict>
</plist>
`

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// RenderPlist renders the tunnel LaunchAgent; every value is validated first.
func RenderPlist(label, key, knownHosts, target, log string, port int) (string, error) {
	if !reWord.MatchString(label) {
		return "", fmt.Errorf("label %q is not [A-Za-z0-9._-]+", label)
	}
	for name, p := range map[string]string{"key": key, "known-hosts": knownHosts, "log": log} {
		if !rePath.MatchString(p) {
			return "", fmt.Errorf("%s %q is not an absolute plain path", name, p)
		}
	}
	if !reTarget.MatchString(target) {
		return "", fmt.Errorf("target %q is not user@host", target)
	}
	if port < 1024 || port > 65535 {
		return "", fmt.Errorf("port %d outside 1024..65535", port)
	}
	t := template.Must(template.New("p").Parse(plistTmpl))
	var b bytes.Buffer
	err := t.Execute(&b, map[string]any{"Label": esc(label), "Key": esc(key), "KnownHosts": esc(knownHosts), "Target": esc(target), "Log": esc(log), "Port": port})
	return b.String(), err
}

// AuthLine turns a public key line into a restricted authorized_keys entry.
func AuthLine(pub string, from []string) (string, error) {
	pub = strings.TrimSpace(pub)
	if strings.ContainsAny(pub, "\r\n") || !rePub.MatchString(pub) {
		return "", errors.New("public key must be exactly one ssh-ed25519 line")
	}
	if len(from) == 0 {
		return "", errors.New("at least one --from address is required")
	}
	for _, f := range from {
		if !reFrom.MatchString(f) {
			return "", fmt.Errorf("from entry %q is not an address or CIDR", f)
		}
	}
	return `from="` + strings.Join(from, ",") + `",restrict ` + pub + "\n", nil
}

// rename is a seam so a test can force the final step of MergeLine to fail.
var rename = os.Rename

// MergeLine appends line to the file at path unless a line is already there
// (exact match), creating the file with mode 0600; the write is atomic.
func MergeLine(path, line string) (added bool, err error) {
	cur, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	want := strings.TrimSuffix(line, "\n")
	blob := keyID(want)
	for _, l := range strings.Split(string(cur), "\n") {
		if l == want {
			return false, nil
		}
		// The same key under other options (for instance no from=/restrict) would
		// stay valid beside the restricted line: refuse instead of adding.
		if blob != "" && keyID(l) == blob {
			return false, fmt.Errorf("%s already lists this key with different options; remove that line first", path)
		}
	}
	out := string(cur)
	if out != "" && !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	out += want + "\n"
	// A fresh, exclusively created (O_EXCL) 0600 file beside the target: a
	// pre-planted ".tmp" name or symlink is never followed or reused.
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return false, err
	}
	tmp := f.Name()
	_, werr := f.WriteString(out)
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = rename(tmp, path)
	}
	if werr != nil {
		os.Remove(tmp)
		return false, werr
	}
	return true, nil
}

// advancePastOptions is a literal port of OpenSSH's
// sshkey_advance_past_options (sshkey.c): it skips the options field of an
// authorized_keys line and the blanks after it. A backslash only protects an
// immediately following double quote (inside or outside quotes), a quote
// toggles quoting, and only an unquoted space or tab ends the field. A line that
// ends inside a quote has no rest, so no key follows.
func advancePastOptions(s string) (rest string) {
	quoted := false
	i := 0
	for ; i < len(s) && (quoted || (s[i] != ' ' && s[i] != '\t')); i++ {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] == '"' {
			i++ // skip both
		} else if s[i] == '"' {
			quoted = !quoted
		}
	}
	// an unterminated quote ran i to len(s): the rest is empty
	return strings.TrimLeft(s[i:], " \t")
}

// nextToken returns the text up to the first space or tab, and the rest.
func nextToken(s string) (tok, rest string) {
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, ""
	}
	return s[:i], strings.TrimLeft(s[i:], " \t")
}

// isKeyType reports whether a token is a public key algorithm name.
func isKeyType(t string) bool {
	return strings.HasPrefix(t, "ssh-") || strings.HasPrefix(t, "ecdsa-") || strings.HasPrefix(t, "sk-")
}

// lastKeyBlob returns the base64 blob of the ssh-ed25519 key of an
// authorized_keys line, or "" when the line holds none. The line is
// [options] keytype blob [comment]; like sshd, a leading key type means no
// options, otherwise the options are skipped as OpenSSH does, so text inside a
// quoted option or the comment never counts as a key. A trailing CR is dropped
// and whitespace other than space and tab inside the blob is ignored, as the
// base64 decoder of OpenSSH does.
func lastKeyBlob(l string) string {
	s := strings.TrimLeft(strings.TrimSuffix(l, "\r"), " \t")
	if s == "" || s[0] == '#' {
		return ""
	}
	typ, rest := nextToken(s)
	if !isKeyType(typ) {
		typ, rest = nextToken(advancePastOptions(s))
	}
	if typ != "ssh-ed25519" {
		return ""
	}
	blob, _ := nextToken(rest)
	// byte-wise: a rune-wise map would rewrite invalid UTF-8 as U+FFFD
	out := make([]byte, 0, len(blob))
	for i := 0; i < len(blob); i++ {
		if c := blob[i]; c != '\r' && c != '\n' && c != '\v' && c != '\f' {
			out = append(out, c)
		}
	}
	return string(out)
}

// keyID is the identity of the key of a line: the decoded blob bytes, so two
// spellings of one key (padding, embedded blanks) compare equal.
func keyID(l string) string {
	b := lastKeyBlob(l) // "" decodes to ""
	if d, err := base64.StdEncoding.DecodeString(b); err == nil {
		return string(d)
	}
	if d, err := base64.RawStdEncoding.DecodeString(b); err == nil {
		return string(d)
	}
	return b
}

// httpsOnly refuses a redirect to anything but https, so the digest header
// never comes from a plaintext hop.
func httpsOnly(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refusing redirect to %s", req.URL.Scheme)
	}
	if len(via) >= 5 {
		return errors.New("too many redirects")
	}
	return nil
}

// HostLine turns a host public key file into a known_hosts entry for the
// loopback tunnel port, dropping the comment.
func HostLine(pub string, port int) (string, error) {
	f := strings.Fields(strings.TrimSpace(pub))
	if len(f) < 2 || strings.ContainsAny(pub, "\r\n") && len(strings.Split(strings.TrimSpace(pub), "\n")) > 1 || !rePub.MatchString(f[0]+" "+f[1]) {
		return "", errors.New("host key must be exactly one ssh-ed25519 line")
	}
	if port < 1024 || port > 65535 {
		return "", fmt.Errorf("port %d outside 1024..65535", port)
	}
	return fmt.Sprintf("[127.0.0.1]:%d %s %s\n", port, f[0], f[1]), nil
}

// AgentState keeps only the lifecycle lines of a `launchctl print` dump (the
// full dump carries the tunnel's arguments, which name the GARM host).
func AgentState(dump string) string {
	var b strings.Builder
	first := true
	for _, l := range strings.Split(dump, "\n") {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, "state = ") && first:
			first = false
			b.WriteString(t + "\n")
		case strings.HasPrefix(t, "runs = "), strings.HasPrefix(t, "pid = "), strings.HasPrefix(t, "last exit code = "):
			b.WriteString(t + "\n")
		}
	}
	if b.Len() == 0 {
		return "no agent state found\n"
	}
	return b.String()
}

var reImage = regexp.MustCompile(`^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+(:[A-Za-z0-9._-]+)?(@sha256:[0-9a-f]{64})?$`)

// ProviderConfig renders /etc/garm/tart/provider.toml for a Mac reached
// through the loopback tunnel.
func ProviderConfig(user, image string, port int) (string, error) {
	if !reWord.MatchString(user) {
		return "", fmt.Errorf("user %q is not [A-Za-z0-9._-]+", user)
	}
	if !reImage.MatchString(image) || !strings.Contains(image, "@sha256:") {
		return "", fmt.Errorf("image %q must be pinned by digest", image)
	}
	if port < 1024 || port > 65535 {
		return "", fmt.Errorf("port %d outside 1024..65535", port)
	}
	return fmt.Sprintf(`host = "127.0.0.1"
port = %d
user = "%s"
key_file = "/etc/garm/tart/id_ed25519"
known_hosts_file = "/etc/garm/tart/known_hosts"
base_image = "%s"
log_dir = "/Users/%s/.garm-provider-tart/logs"
`, port, user, image, user), nil
}

// parseBearerChallenge reads a `Bearer realm="...",service="...",scope="..."`
// WWW-Authenticate value (RFC 6750 / Docker token authentication).
func parseBearerChallenge(h string) (realm, service, scope string, ok bool) {
	h = strings.TrimSpace(h)
	// the auth scheme is case-insensitive (RFC 9110 11.1)
	if len(h) < 7 || !strings.EqualFold(h[:7], "Bearer ") {
		return "", "", "", false
	}
	rest := h[7:]
	for _, p := range splitParams(rest) {
		k, v, has := strings.Cut(p, "=")
		if !has {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"`)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "realm":
			realm = v
		case "service":
			service = v
		case "scope":
			scope = v
		}
	}
	return realm, service, scope, realm != ""
}

// splitParams splits on commas outside double quotes.
func splitParams(s string) []string {
	var out []string
	start, inQ := 0, false
	for i, r := range s {
		switch {
		case r == '"':
			inQ = !inQ
		case r == ',' && !inQ:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// tokenURL builds the token request from a challenge. The realm must use the
// scheme the registry was reached with (no downgrade) and carry no credentials;
// the request is anonymous, so nothing secret goes to whatever host it names.
func tokenURL(realm, service, scope, scheme string) (string, error) {
	u, err := url.Parse(realm)
	if err != nil || u.Scheme != scheme || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("token: unusable realm %q", realm)
	}
	q := u.Query()
	if service != "" {
		q.Set("service", service)
	}
	q.Set("scope", scope)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// Resolve returns repo@sha256:... for an image reference, asking the registry
// (HEAD on the manifest, with an anonymous pull token fetched from the realm
// the registry names when it answers 401). The scheme is a parameter so tests
// can point it at a fake registry.
func Resolve(ctx context.Context, c *http.Client, scheme, ref string) (string, error) {
	m := reRef.FindStringSubmatch(ref)
	if m == nil || strings.Contains(ref, "@") {
		return "", fmt.Errorf("image %q must be host/path[:tag] without a digest", ref)
	}
	host, repo, tag := m[1], m[2], m[3]
	if tag == "" {
		tag = "latest"
	}
	do := func(cl *http.Client, method, u string, hdr map[string]string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, u, nil)
		if err != nil {
			return nil, err
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		return cl.Do(req)
	}
	get := func(method, u string, hdr map[string]string) (*http.Response, error) {
		return do(c, method, u, hdr)
	}
	// The token endpoint is named by the registry's answer: a redirect from it
	// is not followed (it surfaces as "token: HTTP 3xx") so the realm cannot
	// bounce the request to a host the registry never named.
	noRedirect := *c
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	manifest := scheme + "://" + host + "/v2/" + repo + "/manifests/" + tag
	hdr := map[string]string{
		"Accept": "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, " +
			"application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json",
	}
	// Distribution token auth: ask first without credentials; a registry that
	// wants a token says where (WWW-Authenticate: Bearer realm=..., service=...,
	// scope=...), whatever the registry (ghcr.io, Docker Hub, Quay, ...).
	mr, err := get("HEAD", manifest, hdr)
	if err != nil {
		return "", err
	}
	mr.Body.Close()
	if mr.StatusCode == http.StatusUnauthorized {
		var realm, service, scope string
		ok := false
		for _, h := range mr.Header.Values("Www-Authenticate") {
			if realm, service, scope, ok = parseBearerChallenge(h); ok {
				break
			}
		}
		if !ok {
			return "", errors.New("token: no Bearer challenge from the registry")
		}
		if scope == "" {
			scope = "repository:" + repo + ":pull"
		}
		tu, err := tokenURL(realm, service, scope, scheme)
		if err != nil {
			return "", err
		}
		tr, err := do(&noRedirect, "GET", tu, nil)
		if err != nil {
			return "", err
		}
		defer tr.Body.Close()
		var tok struct {
			Token       string `json:"token"`
			AccessToken string `json:"access_token"`
		}
		if tr.StatusCode != 200 {
			return "", fmt.Errorf("token: HTTP %d", tr.StatusCode)
		}
		if err := json.NewDecoder(io.LimitReader(tr.Body, 1<<16)).Decode(&tok); err != nil || tok.Token+tok.AccessToken == "" {
			return "", errors.New("token: no token in answer")
		}
		bearer := tok.Token
		if bearer == "" {
			bearer = tok.AccessToken
		}
		hdr["Authorization"] = "Bearer " + bearer
		mr, err = get("HEAD", manifest, hdr)
		if err != nil {
			return "", err
		}
		defer mr.Body.Close()
	}
	if mr.StatusCode != 200 {
		return "", fmt.Errorf("manifest: HTTP %d", mr.StatusCode)
	}
	d := mr.Header.Get("Docker-Content-Digest")
	if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(d) {
		return "", fmt.Errorf("manifest: bad digest header %q", d)
	}
	return host + "/" + repo + "@" + d, nil
}

// RootCmd builds the command tree.
func RootCmd() *cobra.Command {
	root := &cobra.Command{Use: "macctl", Short: "Helpers for the garm:mac:* tasks", SilenceUsage: true}
	var label, key, kh, target, log string
	var port int
	plist := &cobra.Command{Use: "plist", Short: "Render the reverse-tunnel LaunchAgent", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := RenderPlist(label, key, kh, target, log, port)
			if err != nil {
				return err
			}
			_, err = io.WriteString(cmd.OutOrStdout(), s)
			return err
		}}
	plist.Flags().StringVar(&label, "label", "net.garm-ci.tunnel", "LaunchAgent label")
	plist.Flags().StringVar(&key, "key", "", "tunnel private key (absolute path)")
	plist.Flags().StringVar(&kh, "known-hosts", "", "pinned known_hosts file (absolute path)")
	plist.Flags().StringVar(&target, "target", "", "user@host of the GARM host tunnel account")
	plist.Flags().StringVar(&log, "log", "", "stderr log file (absolute path)")
	plist.Flags().IntVar(&port, "port", 2222, "remote loopback port")

	var pubFile, merge string
	var from []string
	auth := &cobra.Command{Use: "authline", Short: "Render a restricted authorized_keys line", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := os.ReadFile(pubFile)
			if err != nil {
				return err
			}
			s, err := AuthLine(string(b), from)
			if err != nil {
				return err
			}
			if merge != "" {
				added, err := MergeLine(merge, s)
				if err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "merged into %s (added=%v)\n", merge, added)
				return err
			}
			_, err = io.WriteString(cmd.OutOrStdout(), s)
			return err
		}}
	auth.Flags().StringVar(&merge, "merge", "", "append the line to this file unless present (mode 0600)")
	auth.Flags().StringVar(&pubFile, "pubkey", "", "public key file")
	auth.Flags().StringSliceVar(&from, "from", nil, "allowed source addresses/CIDRs (required)")

	res := &cobra.Command{Use: "resolve <image>", Short: "Print the image pinned by digest", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
			defer cancel()
			s, err := Resolve(ctx, &http.Client{Timeout: 20 * time.Second, CheckRedirect: httpsOnly}, "https", a[0])
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), s)
			return err
		}}
	var hostPub string
	var hport int
	hl := &cobra.Command{Use: "hostline", Short: "Render the known_hosts entry of the Mac behind the tunnel", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := os.ReadFile(hostPub)
			if err != nil {
				return err
			}
			s, err := HostLine(string(b), hport)
			if err != nil {
				return err
			}
			_, err = io.WriteString(cmd.OutOrStdout(), s)
			return err
		}}
	hl.Flags().StringVar(&hostPub, "pubkey", "", "the Mac's ssh_host_ed25519_key.pub")
	hl.Flags().IntVar(&hport, "port", 2222, "tunnel port")

	var cuser, cimage string
	var cport int
	cfg := &cobra.Command{Use: "config", Short: "Render the provider.toml for the tunnelled Mac", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := ProviderConfig(cuser, cimage, cport)
			if err != nil {
				return err
			}
			_, err = io.WriteString(cmd.OutOrStdout(), s)
			return err
		}}
	cfg.Flags().StringVar(&cuser, "user", "", "the Mac's runner account")
	cfg.Flags().StringVar(&cimage, "image", "", "base image pinned by digest")
	cfg.Flags().IntVar(&cport, "port", 2222, "tunnel port")
	st := &cobra.Command{Use: "agentstate <file>", Short: "Summarise a saved `launchctl print` dump (state, runs, pid, last exit code only)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			b, err := os.ReadFile(a[0])
			if err != nil {
				return err
			}
			_, err = io.WriteString(cmd.OutOrStdout(), AgentState(string(b)))
			return err
		}}
	root.AddCommand(plist, auth, res, hl, cfg, st)
	return root
}

func main() {
	if err := RootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "macctl:", err)
		osExit(1)
	}
}
