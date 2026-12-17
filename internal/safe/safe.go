// Package safe holds the strict allow-list validators every untrusted or
// operator-supplied string passes through before it reaches a command line,
// a remote shell or a guest script. Each validator is an allow-list: anything
// not explicitly permitted is refused, and no validator ever "cleans" input.
package safe

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var (
	vmNameRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
	imageRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$`)
	hostRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:_-]{0,253}$`)
	userRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,31}$`)
	jumpRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@.:,_\[\]-]{0,509}$`)
	remotePath = regexp.MustCompile(`^/[A-Za-z0-9._/+-]{1,254}$`)
	labelRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._ :/+=-]{0,63}$`)
	tokenRe    = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{1,1000}$`)
	poolIDRe   = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)
	fileRe     = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,128}$`)
	sha256Re   = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	// shellWord is the only shape allowed inside a remote command line.
	shellWord = regexp.MustCompile(`^[A-Za-z0-9._/:@=+,-]+$`)
)

// VMName validates a Tart VM name.
func VMName(s string) error { return match("vm name", vmNameRe, s) }

// Image validates an image reference (local VM name or OCI reference).
func Image(s string) error { return match("image reference", imageRe, s) }

// Host validates an SSH host name or address.
func Host(s string) error { return match("host", hostRe, s) }

// User validates a Unix account name.
func User(s string) error { return match("user", userRe, s) }

// ProxyJump validates an ssh -J value.
func ProxyJump(s string) error { return match("proxy_jump", jumpRe, s) }

// RemotePath validates an absolute path that is interpolated into a remote shell.
func RemotePath(s string) error { return match("remote path", remotePath, s) }

// Label validates one runner label.
func Label(s string) error { return match("label", labelRe, s) }

// Token validates an opaque bearer/registration token.
func Token(s string) error { return match("token", tokenRe, s) }

// PoolID validates a GARM pool identifier.
func PoolID(s string) error { return match("pool id", poolIDRe, s) }

// FileName validates a bare file name (no directory part).
func FileName(s string) error { return match("file name", fileRe, s) }

// SHA256 validates a hex SHA-256 digest.
func SHA256(s string) error { return match("sha256", sha256Re, s) }

// ShellWord validates one token of a remote command line.
func ShellWord(s string) error { return match("command word", shellWord, s) }

// HTTPURL validates an http(s) URL carrying no credentials, whitespace,
// quotes or shell metacharacters; it is later placed inside a quoted
// string of the guest script, so the character set is deliberately small.
func HTTPURL(field, s string) error {
	if len(s) == 0 || len(s) > 2048 {
		return fmt.Errorf("%s: length %d out of range", field, len(s))
	}
	for _, r := range s {
		if r <= 0x20 || r >= 0x7f || strings.ContainsRune("\"'`\\$<>|;&(){}*!^", r) {
			return fmt.Errorf("%s: forbidden character %q", field, r)
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("%s: scheme must be http or https", field)
	}
	if u.Host == "" || u.User != nil {
		return fmt.Errorf("%s: missing host or embedded credentials", field)
	}
	return nil
}

func match(what string, re *regexp.Regexp, s string) error {
	if !re.MatchString(s) {
		return fmt.Errorf("invalid %s %q", what, truncate(s))
	}
	return nil
}

func truncate(s string) string {
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}
