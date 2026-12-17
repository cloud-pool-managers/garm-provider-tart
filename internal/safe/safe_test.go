package safe

import (
	"strings"
	"testing"
)

func TestValidators(t *testing.T) {
	ok := []struct {
		f func(string) error
		s string
	}{
		{VMName, "garm-11111111-runner_1.x"},
		{Image, "ghcr.io/cirruslabs/macos-sequoia-base:latest"},
		{Image, "ghcr.io/a/b@sha256:abcd"},
		{Host, "127.0.0.1"},
		{Host, "mac.example.org"},
		{User, "tartrunner"},
		{RemotePath, "/opt/homebrew/bin/tart"},
		{PoolID, "11111111-2222-3333-4444-555555555555"},
		{FileName, "actions-runner-osx-arm64-2.300.0.tar.gz"},
		{Token, "eyJhbGciOi.eyJzdWIi.sig-_"},
	}
	for _, c := range ok {
		if err := c.f(c.s); err != nil {
			t.Errorf("%q refused: %v", c.s, err)
		}
	}
	bad := []struct {
		f func(string) error
		s string
	}{
		{VMName, ""}, {VMName, "-x"}, {VMName, "a b"}, {VMName, "a;b"}, {VMName, strings.Repeat("a", 64)}, {VMName, "a\nb"},
		{Image, "a b"}, {Image, "$(id)"}, {Image, "-x"},
		{Host, "-oProxyCommand=x"}, {Host, "a b"}, {Host, ""},
		{User, "-x"}, {User, "a@b"},
		{RemotePath, "relative"}, {RemotePath, "/a b"}, {RemotePath, "/a;b"},
		{PoolID, "short"}, {PoolID, "x$(id)aaaaaaaa"},
		{FileName, "../x"}, {FileName, "a/b"},
		{Token, ""}, {Token, "a b"}, {Token, `a"b`}, {Token, "a$b"},
		{ShellWord, "a b"}, {ShellWord, "$x"}, {ShellWord, "a;b"}, {ShellWord, ""}, {ShellWord, "a\nb"},
		{SHA256, "zz"}, {Label, "a\"b"}, {Label, "x$(id)"},
	}
	for _, c := range bad {
		if err := c.f(c.s); err == nil {
			t.Errorf("%q accepted", c.s)
		}
	}
}

func TestHTTPURL(t *testing.T) {
	for _, s := range []string{"https://garm.example.org/api/v1/metadata", "http://10.0.0.1:9997/x?a=b"} {
		if err := HTTPURL("u", s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"file:///etc/passwd", "ftp://x", "https://u:p@x/", "https://x/\"y", "https://x/$(id)",
		"https://x/a b", "https://x/\n", "https://x/`id`", "", "https://" + strings.Repeat("a", 3000)} {
		if err := HTTPURL("u", s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestHTTPURLParseErrorAndBounds(t *testing.T) {
	err := HTTPURL("meta", "http://host:abc/")
	if err == nil || !strings.Contains(err.Error(), "meta") || !strings.Contains(err.Error(), "port") {
		t.Fatalf("bad port must be a parse error naming the field, got %v", err)
	}
	long := "https://x/" + strings.Repeat("a", 2048-len("https://x/"))
	if err := HTTPURL("u", long); err != nil {
		t.Fatalf("2048 bytes refused: %v", err)
	}
	if err := HTTPURL("u", long+"a"); err == nil {
		t.Fatal("2049 bytes accepted")
	}
	if err := HTTPURL("u", "https:///path"); err == nil {
		t.Fatal("empty host accepted")
	}
}

func TestErrorMessagesAreTruncated(t *testing.T) {
	s40 := strings.Repeat("a", 39) + " "
	err := ShellWord(s40)
	if err == nil || strings.Contains(err.Error(), "...") || !strings.Contains(err.Error(), "command word") {
		t.Fatalf("40-byte value must be quoted whole: %v", err)
	}
	err = ShellWord(s40 + "b")
	if err == nil || !strings.Contains(err.Error(), strings.Repeat("a", 39)+" ...") {
		t.Fatalf("41-byte value must be cut at 40: %v", err)
	}
	if err := ShellWord("a_b-c.d/e:f@g=h+i,j"); err != nil {
		t.Fatalf("valid word refused: %v", err)
	}
	if err := ShellWord("a b"); err == nil {
		t.Fatal("invalid word accepted")
	}
}

func FuzzValidators(f *testing.F) {
	for _, s := range []string{"garm-a", "a b", "$(id)", "ghcr.io/x:1", "\x00", "https://x/y"} {
		f.Add(s)
	}
	const meta = " ;&|$`\"'\\\n\r\t<>(){}*?!#~"
	f.Fuzz(func(t *testing.T, s string) {
		for name, fn := range map[string]func(string) error{
			"vm": VMName, "image": Image, "host": Host, "user": User, "remote": RemotePath,
			"file": FileName, "word": ShellWord, "pool": PoolID,
		} {
			if fn(s) == nil && strings.ContainsAny(s, " ;&|$`\"'\\\n\r\t<>(){}*?!#") {
				t.Fatalf("%s accepted shell metacharacters: %q", name, s)
			}
		}
		if VMName(s) == nil && s[0] == '-' {
			t.Fatalf("leading dash accepted: %q", s)
		}
		if err := HTTPURL("u", s); err == nil && strings.ContainsAny(s, meta[:11]+"\n\r\t") {
			t.Fatalf("url accepted metacharacters: %q", s)
		}
	})
}
