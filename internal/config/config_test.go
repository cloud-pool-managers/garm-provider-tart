package config

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"
)

const minimal = `
host = "127.0.0.1"
port = 2222
user = "tartrunner"
key_file = "/etc/garm/tart/id_ed25519"
known_hosts_file = "/etc/garm/tart/known_hosts"
base_image = "ghcr.io/cirruslabs/macos-sequoia-base:latest"
`

func TestDefaults(t *testing.T) {
	c, err := Parse([]byte(minimal), "/etc/garm")
	if err != nil {
		t.Fatal(err)
	}
	if c.MaxVMs != 2 || c.TartPath != "/opt/homebrew/bin/tart" || c.VMPrefix != "garm-" ||
		c.IPTimeout.Duration != 5*time.Minute || c.LockFile != "/etc/garm/garm-provider-tart.lock" ||
		c.DefaultCPU != 4 || c.DefaultMemoryMB != 16384 {
		t.Fatalf("defaults: %+v", c)
	}
}

func TestLogDirAndBudget(t *testing.T) {
	c, err := Parse([]byte(minimal), "/etc/garm")
	if err != nil {
		t.Fatal(err)
	}
	if c.LogDir != "/Users/tartrunner/.garm-provider-tart/logs" {
		t.Fatalf("log_dir default %q", c.LogDir)
	}
	// lock 3m + clone 10m + ip 5m + agent 5m + bootstrap 10m = 33 min of waits,
	// plus (20 fixed commands + 2 reaps x 8) x 60s = 36 min: 33 + 36 = 69 min.
	if got := c.Budget(); got != 69*time.Minute {
		t.Fatalf("budget %s", got)
	}
	c, err = Parse([]byte(minimal+"\nlog_dir = \"/var/log/garm-tart\""), "/etc/garm")
	if err != nil || c.LogDir != "/var/log/garm-tart" {
		t.Fatalf("explicit log_dir: %v %+v", err, c)
	}
	for _, bad := range []string{`"relative"`, `"/a b"`, `"/x;rm"`} {
		if _, err := Parse([]byte(minimal+"\nlog_dir = "+bad), "/etc/garm"); err == nil {
			t.Fatalf("log_dir %s accepted", bad)
		}
	}
}

func TestRejects(t *testing.T) {
	cases := map[string]string{
		"unknown key":    minimal + "\nbogus = 1",
		"max_vms 3":      minimal + "\nmax_vms = 3",
		"max_vms 0 neg":  minimal + "\nmax_vms = -1",
		"host injection": strings.Replace(minimal, "127.0.0.1", "a;b", 1),
		"host dash":      strings.Replace(minimal, "127.0.0.1", "-oProxyCommand=x", 1),
		"user":           strings.Replace(minimal, "tartrunner", "a b", 1),
		"relative key":   strings.Replace(minimal, "/etc/garm/tart/id_ed25519", "id", 1),
		"no known_hosts": strings.Replace(minimal, `known_hosts_file = "/etc/garm/tart/known_hosts"`, "", 1),
		"bad image":      strings.Replace(minimal, "ghcr.io/cirruslabs/macos-sequoia-base:latest", "x y", 1),
		"timeout 0 neg":  minimal + "\nip_timeout = \"-5s\"",
		"timeout huge":   minimal + "\nip_timeout = \"999h\"",
		"timeout junk":   minimal + "\nip_timeout = \"soon\"",
		"tart path":      minimal + "\ntart_path = \"tart; id\"",
		"ssh path":       minimal + "\nssh_path = \"relative/ssh\"",
		"prefix":         minimal + "\nvm_prefix = \"a b\"",
		"default > max":  minimal + "\ndefault_cpu = 9",
		"not toml":       "\x00\x01",
	}
	for name, in := range cases {
		if _, err := Parse([]byte(in), "/x"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestImageAllowed(t *testing.T) {
	c, err := Parse([]byte(minimal+"\nallowed_images = [\"ghcr.io/x/y:1\"]"), "/x")
	if err != nil {
		t.Fatal(err)
	}
	if !c.ImageAllowed("ghcr.io/x/y:1") || !c.ImageAllowed(c.BaseImage) || c.ImageAllowed("other") {
		t.Fatal("allow-list wrong")
	}
}

func TestLoadRefusesNonRegular(t *testing.T) {
	if _, err := Load(t.TempDir()); err == nil {
		t.Fatal("directory accepted")
	}
	c, err := Load("/nonexistent/x.toml")
	if err == nil || c != nil || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: config %v, error %v", c, err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(minimal))
	f.Add([]byte(minimal + "\nmax_vms = 3"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := Parse(b, "/x")
		if err != nil {
			return
		}
		// Anything accepted must honour the invariants the rest relies on.
		if c.MaxVMs < 1 || c.MaxVMs > MaxLicensedVMs {
			t.Fatalf("max_vms %d escaped validation", c.MaxVMs)
		}
		for _, d := range []time.Duration{c.CommandTimeout.Duration, c.CloneTimeout.Duration, c.IPTimeout.Duration,
			c.AgentTimeout.Duration, c.BootstrapTimeout.Duration, c.LockTimeout.Duration, c.PollInterval.Duration} {
			if d <= 0 || d > 24*time.Hour {
				t.Fatalf("timeout %s escaped validation", d)
			}
		}
		if strings.ContainsAny(c.Host+c.User+c.TartPath+c.BaseImage, " ;&|$`\"'\\\n<>()") {
			t.Fatalf("shell metacharacter accepted: %+v", c)
		}
	})
}

// A create may first reap every stale VM of ours (stop, job removal, delete and
// log removal: four commands each, up to max_vms of them), and a failed create
// deletes its VM under a context of three command timeouts; GARM's
// exec_timeout_seconds must cover all of it.
func TestBudgetCoversReapingAndCleanup(t *testing.T) {
	c, err := Parse([]byte(minimal), "/etc/garm")
	if err != nil {
		t.Fatal(err)
	}
	waits := c.LockTimeout.Duration + c.CloneTimeout.Duration + c.IPTimeout.Duration +
		c.AgentTimeout.Duration + c.BootstrapTimeout.Duration
	cmd := c.CommandTimeout.Duration
	const (
		// list, set, mkdir, leftover job remove, wrapper tee and mv, submit,
		// WaitRunning (deadline + one overshooting list), ip and agent
		// overshoot, the log tail, and the failure cleanup (8 command timeouts).
		fixed   = 1 + 1 + 1 + 1 + 2 + 1 + 2 + 1 + 1 + 1 + 8
		perReap = 8 // stop, 2 x (remove + verifying list), stop, delete, rm log
	)
	want := waits + time.Duration(fixed+c.MaxVMs*perReap)*cmd
	if got := c.Budget(); got != want {
		t.Fatalf("budget %s, want %s", got, want)
	}
	one, err := Parse([]byte(minimal+"\nmax_vms = 1"), "/etc/garm")
	if err != nil {
		t.Fatal(err)
	}
	if c.Budget()-one.Budget() != perReap*cmd {
		t.Fatalf("one more VM to reap must add %d commands: %s vs %s", perReap, c.Budget(), one.Budget())
	}
}
