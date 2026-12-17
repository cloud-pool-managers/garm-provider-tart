package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEachGuardSaysWhy(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"toml", "\x00", "config:"},
		{"unknown", minimal + "\nbogus = 1", "unknown key"},
		{"host", strings.Replace(minimal, "127.0.0.1", "a;b", 1), "host"},
		{"user", strings.Replace(minimal, "tartrunner", "a b", 1), "user"},
		{"tart_path", minimal + "\ntart_path = \"rel\"", "tart_path"},
		{"base_image", strings.Replace(minimal, "ghcr.io/cirruslabs/macos-sequoia-base:latest", "x y", 1), "base_image"},
		{"guest_user", minimal + "\nguest_user = \"a b\"", "guest_user"},
		{"port high", minimal + "\nport = 70000", "port"},
		{"port neg", strings.Replace(minimal, "port = 2222", "port = -1", 1), "port"},
		{"proxy", minimal + "\nproxy_jump = \"a b\"", "config:"},
		{"key required", strings.Replace(minimal, `key_file = "/etc/garm/tart/id_ed25519"`, "", 1), "key_file is required"},
		{"key relative", strings.Replace(minimal, "/etc/garm/tart/id_ed25519", "id", 1), "key_file must be an absolute path"},
		{"key newline", strings.Replace(minimal, "/etc/garm/tart/id_ed25519", "/a\\nb", 1), "absolute path"},
		{"lock relative", minimal + "\nlock_file = \"l\"", "lock_file must be an absolute path"},
		{"ssh path", minimal + "\nssh_path = \"rel/ssh\"", "ssh_path"},
		{"prefix long", minimal + "\nvm_prefix = \"" + strings.Repeat("a", 17) + "\"", "longer than 16"},
		{"prefix bad", minimal + "\nvm_prefix = \"a b\"", "vm_prefix"},
		{"max_vms 3", minimal + "\nmax_vms = 3", "licence"},
		{"max_vms neg", minimal + "\nmax_vms = -1", "max_vms"},
		{"images many", minimal + "\nallowed_images = [" + strings.Repeat(`"a/b",`, 65) + "]", "too many"},
		{"image bad", minimal + "\nallowed_images = [\"a b\"]", "allowed_images"},
		{"max_cpu 0 via neg", minimal + "\nmax_cpu = -1", "out of range"},
		{"max_cpu 65", minimal + "\nmax_cpu = 65", "out of range"},
		{"mem low", minimal + "\nmax_memory_mb = 1023\ndefault_memory_mb = 1024", "out of range"},
		{"mem high", minimal + "\nmax_memory_mb = 1048577", "out of range"},
		{"disk 0", minimal + "\nmax_disk_gb = -1", "out of range"},
		{"disk high", minimal + "\nmax_disk_gb = 4097", "out of range"},
		{"def cpu > max", minimal + "\ndefault_cpu = 9", "default_"},
		{"def cpu neg", minimal + "\ndefault_cpu = -1", "default_"},
		{"def mem low", minimal + "\ndefault_memory_mb = 1023", "default_"},
		{"def mem > max", minimal + "\ndefault_memory_mb = 16385", "default_"},
		{"def disk neg", minimal + "\ndefault_disk_gb = -1", "default_"},
		{"def disk > max", minimal + "\ndefault_disk_gb = 201", "default_"},
		{"dur neg", minimal + "\nip_timeout = \"-1s\"", "out of range"},
		{"dur 24h+", minimal + "\nip_timeout = \"24h1s\"", "out of range"},
		{"too big", strings.Repeat("#", maxConfigSize+1), "larger than 1 MiB"},
	}
	for _, c := range cases {
		_, err := Parse([]byte(c.in), "/x")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want error containing %q, got %v", c.name, c.want, err)
		}
	}
}

func TestBoundariesAccepted(t *testing.T) {
	ok := []string{
		minimal + "\nmax_vms = 1\n",
		strings.Replace(minimal, "port = 2222", "port = 65535", 1),
		minimal + "\nmax_cpu = 64\ndefault_cpu = 64\n",
		minimal + "\nmax_memory_mb = 1048576\ndefault_memory_mb = 1048576\n",
		minimal + "\nmax_memory_mb = 1024\ndefault_memory_mb = 1024\n",
		minimal + "\nmax_disk_gb = 4096\ndefault_disk_gb = 4096\n",
		minimal + "\ndefault_disk_gb = 200\n",
		minimal + "\nip_timeout = \"24h\"\n",
		minimal + "\nvm_prefix = \"" + strings.Repeat("a", 16) + "\"\n",
		minimal + "\nssh_path = \"/usr/bin/ssh\"\nproxy_jump = \"j@bastion\"\n",
		minimal + "\nallowed_images = [" + strings.Repeat(`"a/b",`, 64) + "]",
	}
	for i, in := range ok {
		if _, err := Parse([]byte(in), "/x"); err != nil {
			t.Errorf("case %d refused: %v", i, err)
		}
	}
}

func TestDurationText(t *testing.T) {
	var d Duration
	if err := d.UnmarshalText([]byte("90s")); err != nil || d.Duration != 90*time.Second {
		t.Fatalf("%v %v", d, err)
	}
	for _, s := range []string{"0s", "-1s", "24h0m1s", "x"} {
		if err := (&Duration{}).UnmarshalText([]byte(s)); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestLoad(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "c.toml")
	if err := os.WriteFile(p, []byte(minimal), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.LockFile != filepath.Join(d, "garm-provider-tart.lock") {
		t.Fatalf("default lock file next to the config: %s", c.LockFile)
	}
	big := filepath.Join(d, "big.toml")
	if err := os.WriteFile(big, []byte(strings.Repeat("#", maxConfigSize+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(big); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatalf("%v", err)
	}
	exact := filepath.Join(d, "exact.toml")
	if err := os.WriteFile(exact, []byte(minimal+strings.Repeat("#", maxConfigSize-len(minimal))), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(exact); err != nil {
		t.Fatalf("a file of exactly 1 MiB must load: %v", err)
	}
}

func TestImageAllowedExact(t *testing.T) {
	c, err := Parse([]byte(minimal+"\nallowed_images = [\"a/b:1\", \"c/d:2\"]"), "/x")
	if err != nil {
		t.Fatal(err)
	}
	for img, want := range map[string]bool{"a/b:1": true, "c/d:2": true, c.BaseImage: true, "a/b:2": false, "": false} {
		if c.ImageAllowed(img) != want {
			t.Errorf("%q", img)
		}
	}
}

func TestDurationBadTextIsRefused(t *testing.T) {
	var d Duration
	if err := d.UnmarshalText([]byte("soon")); err == nil || !strings.Contains(err.Error(), "invalid duration") {
		t.Fatalf("a non-duration must be refused as unparsable, got %v", err)
	}
	if d.Duration != 0 {
		t.Fatalf("a refused text must leave the value alone, got %v", d.Duration)
	}
	if err := d.UnmarshalText([]byte("90s")); err != nil || d.Duration != 90*time.Second {
		t.Fatalf("90s: %v %v", d.Duration, err)
	}
}

func TestLoadGuards(t *testing.T) {
	dir := t.TempDir()

	if _, err := Load(filepath.Join(dir, "absent.toml")); err == nil || !strings.Contains(err.Error(), "config:") {
		t.Fatalf("missing file: %v", err)
	}
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("a directory must be refused as not regular: %v", err)
	}

	big := filepath.Join(dir, "big.toml")
	if err := os.WriteFile(big, []byte(strings.Repeat("#", maxConfigSize+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(big); err == nil || !strings.Contains(err.Error(), "larger than 1 MiB") {
		t.Fatalf("oversize file: %v", err)
	}

	good := filepath.Join(dir, "ok.toml")
	if err := os.WriteFile(good, []byte(minimal), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(good)
	if err != nil || c.Host != "127.0.0.1" {
		t.Fatalf("good file: %v %v", c, err)
	}

	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	locked := filepath.Join(dir, "locked.toml")
	if err := os.WriteFile(locked, []byte(minimal), 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(locked); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("unreadable file must be an error: %v", err)
	}
}
