package host

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloud-pool-managers/garm-provider-tart/internal/config"
)

const cfgTOML = `
host = "127.0.0.1"
port = 2222
user = "tartrunner"
key_file = "/k/id"
known_hosts_file = "/k/kh"
base_image = "ghcr.io/x/y:1"
ip_timeout = "10s"
agent_timeout = "10s"
poll_interval = "1s"
`

type call struct {
	name  string
	args  []string
	stdin []byte
}

func (c call) remote() string { return c.args[len(c.args)-1] }

type fake struct {
	calls []call
	fn    func(c call) (Result, error)
	// jobAlive: `launchctl list LABEL` finds the job (it survived a remove).
	jobAlive bool
}

func (f *fake) Run(_ context.Context, name string, args []string, stdin []byte) (Result, error) {
	c := call{name, args, stdin}
	f.calls = append(f.calls, c)
	if strings.HasPrefix(c.remote(), "/bin/launchctl list ") && !f.jobAlive {
		return Result{}, &ExitError{Code: 113, Stderr: "Could not find service"}
	}
	if f.fn != nil {
		return f.fn(c)
	}
	return Result{}, nil
}

func newHost(t *testing.T, extra string, f *fake) *Host {
	t.Helper()
	cfg, err := config.Parse([]byte(cfgTOML+extra), "/k")
	if err != nil {
		t.Fatal(err)
	}
	h := New(cfg, f)
	h.SetSleep(func(context.Context, time.Duration) error { return nil })
	return h
}

func TestInvalidNamesNeverReachSSH(t *testing.T) {
	f := &fake{}
	h := newHost(t, "", f)
	h.cfg.IPTimeout.Duration = 100 * time.Millisecond
	h.cfg.PollInterval.Duration = 50 * time.Millisecond
	ctx := context.Background()
	bad := "a;b"
	errs := map[string]error{
		"clone-name":  h.Clone(ctx, "ghcr.io/x/y:1", bad),
		"clone-image": h.Clone(ctx, "a b", "ok"),
		"resources":   h.Resources(ctx, bad, 1, 0, 0),
		"start":       h.StartDetached(ctx, bad),
		"waitagent":   h.WaitAgent(ctx, bad),
		"runscript":   h.RunScript(ctx, bad, []byte("x")),
		"stop":        h.Stop(ctx, bad),
		"delete":      h.Delete(ctx, bad),
	}
	_, errs["waitip"] = h.WaitIP(ctx, bad)
	_, errs["ip"] = h.IP(ctx, bad)
	for n, e := range errs {
		if e == nil {
			t.Errorf("%s: accepted an invalid name", n)
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("ssh started %d time(s) for invalid input", len(f.calls))
	}
}

// A name that is a harmless shell word but not a VM name (an option look-alike)
// must be stopped by the validator itself, before any ssh and with its message.
func TestOptionLookalikeNamesAreRefusedByValidator(t *testing.T) {
	f := &fake{}
	h := newHost(t, "", f)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// A mutant that lets the name through must fail fast, not spin 10 s.
	h.cfg.IPTimeout.Duration = 100 * time.Millisecond
	h.cfg.PollInterval.Duration = 50 * time.Millisecond
	bad := "-rf"
	_, ipErr := h.IP(ctx, bad)
	_, waitErr := h.WaitIP(ctx, bad)
	errs := map[string]error{
		"clone-name":  h.Clone(ctx, "ghcr.io/x/y:1", bad),
		"clone-image": h.Clone(ctx, "-img", "ok"),
		"resources":   h.Resources(ctx, bad, 1, 0, 0),
		"start":       h.StartDetached(ctx, bad),
		"waitagent":   h.WaitAgent(ctx, bad),
		"runscript":   h.RunScript(ctx, bad, []byte("x")),
		"stop":        h.Stop(ctx, bad),
		"delete":      h.Delete(ctx, bad),
		"ip":          ipErr,
		"waitip":      waitErr,
	}
	for n, e := range errs {
		want := "vm name"
		if n == "clone-image" {
			want = "image reference"
		}
		if e == nil || !strings.Contains(e.Error(), want) {
			t.Errorf("%s: want a %q refusal, got %v", n, want, e)
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("ssh started %d time(s) for invalid input", len(f.calls))
	}
}

func TestIPIgnoresOutputOfFailedCommand(t *testing.T) {
	f := &fake{fn: func(call) (Result, error) {
		return Result{Stdout: []byte("10.0.0.9\n")}, errors.New("exit 1")
	}}
	if ip, err := newHost(t, "", f).IP(context.Background(), "vm"); ip != "" || err != nil {
		t.Fatalf("a failed `tart ip` must yield no address, got %q %v", ip, err)
	}
}

func TestRemoteRefusesUnsafeWords(t *testing.T) {
	f := &fake{}
	h := newHost(t, "", f)
	h.cfg.TartPath = "/opt/tart; id"
	if _, err := h.List(context.Background()); err == nil || !strings.Contains(err.Error(), "refusing remote command") {
		t.Fatalf("unsafe tart path: %v", err)
	}
	if len(f.calls) != 0 {
		t.Fatal("ssh started")
	}
}

func TestSSHArgsPinned(t *testing.T) {
	f := &fake{fn: func(call) (Result, error) { return Result{Stdout: []byte("[]")}, nil }}
	h := newHost(t, "\nproxy_jump = \"j@bastion\"\n", f)
	if _, err := h.List(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := f.calls[0]
	joined := " " + strings.Join(c.args, " ") + " "
	for _, want := range []string{" StrictHostKeyChecking=yes ", " UserKnownHostsFile=/k/kh ", " -p 2222 ", " ProxyCommand=ssh -F /dev/null ", " ssh://j@bastion ",
		" -- tartrunner@127.0.0.1 ", " IdentityFile=/k/id "} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %v", want, c.args)
		}
	}
	if c.remote() != "/opt/homebrew/bin/tart list --source local --format json" {
		t.Fatalf("remote line: %q", c.remote())
	}
	if c.name != "ssh" {
		t.Fatalf("binary %q", c.name)
	}
}

func TestListParsing(t *testing.T) {
	f := &fake{fn: func(call) (Result, error) {
		return Result{Stdout: []byte(`[{"Name":"a","Running":true},{"Name":"b","State":"Running"},{"Name":"c","Running":false,"State":"stopped"},{"Name":"d"}]`)}, nil
	}}
	vms, err := newHost(t, "", f).List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []VM{{"a", true}, {"b", true}, {"c", false}, {"d", false}}
	if len(vms) != len(want) {
		t.Fatalf("%v", vms)
	}
	for i := range want {
		if vms[i] != want[i] {
			t.Errorf("%d: %v want %v", i, vms[i], want[i])
		}
	}
	f.fn = func(call) (Result, error) { return Result{Stdout: []byte("nope")}, nil }
	if _, err := newHost(t, "", f).List(context.Background()); err == nil || !strings.Contains(err.Error(), "unparsable") {
		t.Fatalf("garbage accepted: %v", err)
	}
	f.fn = func(call) (Result, error) { return Result{}, errors.New("boom") }
	if _, err := newHost(t, "", f).List(context.Background()); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("error lost: %v", err)
	}
}

func TestResourcesWords(t *testing.T) {
	f := &fake{}
	h := newHost(t, "", f)
	ctx := context.Background()
	if err := h.Resources(ctx, "vm", 0, 0, 0); err != nil || len(f.calls) != 0 {
		t.Fatalf("zero resources must be a no-op: %v %d", err, len(f.calls))
	}
	if err := h.Resources(ctx, "vm", 4, 8192, 80); err != nil {
		t.Fatal(err)
	}
	if got := f.calls[0].remote(); got != "/opt/homebrew/bin/tart set vm --cpu 4 --memory 8192 --disk-size 80" {
		t.Fatalf("%q", got)
	}
	f.calls = nil
	_ = h.Resources(ctx, "vm", 0, 8192, 0)
	if got := f.calls[0].remote(); got != "/opt/homebrew/bin/tart set vm --memory 8192" {
		t.Fatalf("%q", got)
	}
	f.calls = nil
	_ = h.Resources(ctx, "vm", 2, 0, 0)
	if got := f.calls[0].remote(); got != "/opt/homebrew/bin/tart set vm --cpu 2" {
		t.Fatalf("%q", got)
	}
	f.calls = nil
	_ = h.Resources(ctx, "vm", 0, 0, 9)
	if got := f.calls[0].remote(); got != "/opt/homebrew/bin/tart set vm --disk-size 9" {
		t.Fatalf("%q", got)
	}
}

func TestStartDetachedSuffixAndErrors(t *testing.T) {
	f := &fake{}
	h := newHost(t, "", f)
	if err := h.StartDetached(context.Background(), "vm"); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(WrapperScript))
	final := "/Users/tartrunner/.garm-provider-tart/logs/wrapper-" + hex.EncodeToString(sum[:])[:8] + ".sh"
	want := []string{
		"/bin/mkdir -p /Users/tartrunner/.garm-provider-tart/logs",
		"/bin/launchctl remove garm.tart.vm",
		"/usr/bin/tee " + final + ".vm.tmp",
		"/bin/mv " + final + ".vm.tmp " + final,
		"/bin/launchctl submit -l garm.tart.vm -o /Users/tartrunner/.garm-provider-tart/logs/vm.log" +
			" -e /Users/tartrunner/.garm-provider-tart/logs/vm.log -- /bin/sh" +
			" " + final + " garm.tart.vm /bin/launchctl /opt/homebrew/bin/tart vm",
	}
	if string(f.calls[2].stdin) != WrapperScript {
		t.Fatalf("the wrapper is not written on stdin: %q", f.calls[2].stdin)
	}
	if len(f.calls) != len(want) {
		t.Fatalf("%d calls: %v", len(f.calls), f.calls)
	}
	for i, w := range want {
		if got := f.calls[i].remote(); got != w {
			t.Fatalf("call %d: %q want %q", i, got, w)
		}
	}
	// Each step's failure is reported (a stale label's removal is the exception).
	for _, failing := range []string{"mkdir", "/usr/bin/tee", "/bin/mv", "submit"} {
		f.fn = func(c call) (Result, error) {
			if strings.Contains(c.remote(), failing) {
				return Result{}, errors.New("x")
			}
			return Result{}, nil
		}
		if err := h.StartDetached(context.Background(), "vm"); err == nil {
			t.Fatalf("%s failure swallowed", failing)
		}
	}
	f.fn = func(c call) (Result, error) {
		if strings.Contains(c.remote(), "launchctl remove") {
			return Result{}, errors.New("no such label")
		}
		return Result{}, nil
	}
	if err := h.StartDetached(context.Background(), "vm"); err != nil {
		t.Fatalf("an absent stale label must not fail the start: %v", err)
	}
}

func TestLogTail(t *testing.T) {
	f := &fake{fn: func(call) (Result, error) {
		return Result{Stdout: []byte("boom\x1b[0m\n" + strings.Repeat("x", 3000))}, nil
	}}
	h := newHost(t, "", f)
	got := h.LogTail(context.Background(), "vm")
	if len(got) != 2048 || strings.ContainsRune(got, 0x1b) {
		t.Fatalf("not bounded/scrubbed: %d bytes", len(got))
	}
	if f.calls[0].remote() != "/usr/bin/tail -n 20 /Users/tartrunner/.garm-provider-tart/logs/vm.log" {
		t.Fatalf("%q", f.calls[0].remote())
	}
	f.fn = func(call) (Result, error) { return Result{Stdout: []byte("partial")}, errors.New("x") }
	if h.LogTail(context.Background(), "vm") != "" {
		t.Fatal("a failed tail must give an empty tail")
	}
	before := len(f.calls)
	f.fn = func(call) (Result, error) { return Result{Stdout: []byte("leak")}, nil }
	if h.LogTail(context.Background(), "a b") != "" || h.LogTail(context.Background(), "-x") != "" || len(f.calls) != before {
		t.Fatal("an invalid name must give an empty tail without any command")
	}
	f.fn = func(call) (Result, error) { return Result{Stdout: []byte("a\tb\nc")}, nil }
	if got := h.LogTail(context.Background(), "vm"); got != "a b\nc" {
		t.Fatalf("%q", got)
	}
}

func TestWaitIP(t *testing.T) {
	n := 0
	f := &fake{fn: func(call) (Result, error) {
		n++
		switch n {
		case 1:
			return Result{}, errors.New("no ip yet")
		case 2:
			return Result{Stdout: []byte("not an ip;\n")}, nil
		}
		return Result{Stdout: []byte("192.168.64.5\n")}, nil
	}}
	h := newHost(t, "", f)
	ip, err := h.WaitIP(context.Background(), "vm")
	if err != nil || ip != "192.168.64.5" || n != 3 {
		t.Fatalf("%q %v n=%d", ip, err, n)
	}

	f2 := &fake{fn: func(call) (Result, error) { return Result{}, errors.New("never") }}
	h2 := newHost(t, "", f2)
	h2.cfg.IPTimeout.Duration = 200 * time.Millisecond
	h2.cfg.PollInterval.Duration = 50 * time.Millisecond
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	if _, err := h2.WaitIP(ctx2, "vm"); !errors.Is(err, ErrNoIP) {
		t.Fatalf("want ErrNoIP, got %v", err)
	}
	// The poll budget: 10s timeout with 1s interval gives a bounded number of attempts.
	if len(f2.calls) < 1 {
		t.Fatal("never tried")
	}

	ctx, cancel := context.WithCancel(context.Background())
	f3 := &fake{fn: func(call) (Result, error) { cancel(); return Result{}, errors.New("x") }}
	if _, err := newHost(t, "", f3).WaitIP(ctx, "vm"); !errors.Is(err, context.Canceled) {
		t.Fatalf("want Canceled, got %v", err)
	}

	// A sleeper failure is propagated.
	f4 := &fake{fn: func(call) (Result, error) { return Result{}, errors.New("x") }}
	h4 := newHost(t, "", f4)
	h4.SetSleep(func(context.Context, time.Duration) error { return errors.New("sleep broke") })
	if _, err := h4.WaitIP(context.Background(), "vm"); err == nil || !strings.Contains(err.Error(), "sleep broke") {
		t.Fatalf("%v", err)
	}
}

func TestWaitIPDeadlineIsReal(t *testing.T) {
	f := &fake{fn: func(call) (Result, error) { return Result{}, errors.New("never") }}
	cfg, err := config.Parse([]byte(cfgTOML), "/k")
	if err != nil {
		t.Fatal(err)
	}
	cfg.IPTimeout.Duration = 50 * time.Millisecond
	cfg.PollInterval.Duration = 10 * time.Millisecond
	h := New(cfg, f)
	h.SetSleep(func(ctx context.Context, d time.Duration) error { time.Sleep(d); return nil })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := h.WaitIP(ctx, "vm"); !errors.Is(err, ErrNoIP) {
		t.Fatalf("want ErrNoIP, got %v", err)
	}
	if len(f.calls) < 2 || len(f.calls) > 8 {
		t.Fatalf("attempts = %d", len(f.calls))
	}
}

func TestIP(t *testing.T) {
	f := &fake{fn: func(call) (Result, error) { return Result{Stdout: []byte(" 10.0.0.9\n")}, nil }}
	h := newHost(t, "", f)
	if ip, err := h.IP(context.Background(), "vm"); err != nil || ip != "10.0.0.9" {
		t.Fatalf("%q %v", ip, err)
	}
	f.fn = func(call) (Result, error) { return Result{Stdout: []byte("a;b")}, nil }
	if ip, _ := h.IP(context.Background(), "vm"); ip != "" {
		t.Fatalf("garbage address %q", ip)
	}
	f.fn = func(call) (Result, error) { return Result{}, errors.New("x") }
	if ip, err := h.IP(context.Background(), "vm"); ip != "" || err != nil {
		t.Fatalf("%q %v", ip, err)
	}
}

func TestWaitAgent(t *testing.T) {
	n := 0
	f := &fake{fn: func(c call) (Result, error) {
		n++
		if n < 3 {
			return Result{}, errors.New("agent down")
		}
		return Result{}, nil
	}}
	h := newHost(t, "", f)
	if err := h.WaitAgent(context.Background(), "vm"); err != nil || n != 3 {
		t.Fatalf("%v n=%d", err, n)
	}
	if got := f.calls[0].remote(); got != "/opt/homebrew/bin/tart exec vm /usr/bin/true" {
		t.Fatalf("%q", got)
	}

	f2 := &fake{fn: func(call) (Result, error) { return Result{}, errors.New("agent down") }}
	cfg, _ := config.Parse([]byte(cfgTOML), "/k")
	cfg.AgentTimeout.Duration = 50 * time.Millisecond
	cfg.PollInterval.Duration = 10 * time.Millisecond
	h2 := New(cfg, f2)
	h2.SetSleep(func(ctx context.Context, d time.Duration) error { time.Sleep(d); return nil })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := h2.WaitAgent(ctx, "vm")
	if err == nil || !strings.Contains(err.Error(), "guest agent not ready") || !strings.Contains(err.Error(), "agent down") {
		t.Fatalf("%v", err)
	}
	if len(f2.calls) < 2 || len(f2.calls) > 8 {
		t.Fatalf("attempts = %d", len(f2.calls))
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	f3 := &fake{fn: func(call) (Result, error) { cancel2(); return Result{}, errors.New("x") }}
	if err := newHost(t, "", f3).WaitAgent(ctx2, "vm"); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	f4 := &fake{fn: func(call) (Result, error) { return Result{}, errors.New("x") }}
	h4 := newHost(t, "", f4)
	h4.SetSleep(func(context.Context, time.Duration) error { return errors.New("sleep broke") })
	if err := h4.WaitAgent(context.Background(), "vm"); err == nil || !strings.Contains(err.Error(), "sleep broke") {
		t.Fatalf("%v", err)
	}
}

func TestRunScriptStdinOnly(t *testing.T) {
	f := &fake{}
	h := newHost(t, "", f)
	if err := h.RunScript(context.Background(), "vm", []byte("SECRET")); err != nil {
		t.Fatal(err)
	}
	c := f.calls[0]
	if string(c.stdin) != "SECRET" || strings.Contains(strings.Join(c.args, " "), "SECRET") {
		t.Fatalf("script not on stdin only: %v", c)
	}
	if c.remote() != "/opt/homebrew/bin/tart exec -i vm /bin/bash -s" {
		t.Fatalf("%q", c.remote())
	}
	f.fn = func(call) (Result, error) { return Result{}, errors.New("x") }
	if err := h.RunScript(context.Background(), "vm", nil); err == nil {
		t.Fatal("error swallowed")
	}
}

func TestStopDeleteWords(t *testing.T) {
	f := &fake{}
	h := newHost(t, "", f)
	if err := h.Stop(context.Background(), "vm"); err != nil || f.calls[0].remote() != "/opt/homebrew/bin/tart stop vm" || len(f.calls) != 4 {
		t.Fatalf("%v %v", err, f.calls)
	}
	f.calls = nil
	f.fn = func(c call) (Result, error) {
		if strings.Contains(c.remote(), " stop ") {
			return Result{}, errors.New("already stopped")
		}
		return Result{}, nil
	}
	if err := h.Delete(context.Background(), "vm"); err != nil {
		t.Fatalf("a failed stop must not fail delete: %v", err)
	}
	wantDel := []string{
		"/opt/homebrew/bin/tart stop vm",
		"/bin/launchctl remove garm.tart.vm",
		"/bin/launchctl list garm.tart.vm",
		"/opt/homebrew/bin/tart stop vm",
		"/opt/homebrew/bin/tart delete vm",
		"/bin/rm -f /Users/tartrunner/.garm-provider-tart/logs/vm.log",
	}
	if len(f.calls) != len(wantDel) {
		t.Fatalf("%v", f.calls)
	}
	for i, w := range wantDel {
		if got := f.calls[i].remote(); got != w {
			t.Fatalf("call %d: %q want %q", i, got, w)
		}
	}
	f.fn = func(c call) (Result, error) { return Result{}, errors.New("nope") }
	if err := h.Delete(context.Background(), "vm"); err == nil {
		t.Fatal("delete failure swallowed")
	}
}

func TestRedactTruncatesStderr(t *testing.T) {
	long := strings.Repeat("e", 3000)
	f := &fake{fn: func(call) (Result, error) { return Result{}, &ExitError{Code: 3, Stderr: long} }}
	err := newHost(t, "", f).Stop(context.Background(), "vm")
	var ee *ExitError
	if !errors.As(err, &ee) || len(ee.Stderr) != 2048+3 || ee.Code != 3 {
		t.Fatalf("%v", err)
	}
	short := strings.Repeat("e", 2048)
	f.fn = func(call) (Result, error) { return Result{}, &ExitError{Code: 1, Stderr: short} }
	err = newHost(t, "", f).Stop(context.Background(), "vm")
	if !errors.As(err, &ee) || ee.Stderr != short {
		t.Fatalf("2048 bytes must be kept whole: %v", err)
	}
	if !strings.Contains((&ExitError{Code: 2, Stderr: " x\n"}).Error(), "exit status 2: x") {
		t.Fatal("error text")
	}
}

func TestConnectSeconds(t *testing.T) {
	for in, want := range map[time.Duration]int{0: 1, 500 * time.Millisecond: 1, time.Second: 1, 7 * time.Second: 7,
		30 * time.Second: 30, 31 * time.Second: 30, time.Hour: 30} {
		if got := connectSeconds(in); got != want {
			t.Errorf("%s: %d want %d", in, got, want)
		}
	}
}

func TestSleepCtx(t *testing.T) {
	if err := sleepCtx(context.Background(), time.Millisecond); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleepCtx(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestOSRunner(t *testing.T) {
	sh := writeScript(t, "#!/bin/sh\ncat\necho err >&2\nexit 0\n")
	res, err := OSRunner{}.Run(context.Background(), sh, nil, []byte("in"))
	if err != nil || string(res.Stdout) != "in" || string(res.Stderr) != "err\n" {
		t.Fatalf("%v %q %q", err, res.Stdout, res.Stderr)
	}
	res, err = OSRunner{}.Run(context.Background(), sh, nil, nil)
	if err != nil || len(res.Stdout) != 0 {
		t.Fatalf("nil stdin: %v %q", err, res.Stdout)
	}
	fail := writeScript(t, "#!/bin/sh\necho bad >&2\nexit 7\n")
	_, err = OSRunner{}.Run(context.Background(), fail, nil, nil)
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code != 7 || !strings.Contains(ee.Stderr, "bad") {
		t.Fatalf("%v", err)
	}
	if _, err := (OSRunner{}).Run(context.Background(), "/nonexistent/binary", nil, nil); err == nil {
		t.Fatal("missing binary accepted")
	} else if errors.As(err, &ee) {
		t.Fatalf("a start failure is not an ExitError: %v", err)
	}
	slow := writeScript(t, "#!/bin/sh\nexec sleep 30\n")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := (OSRunner{}).Run(ctx, slow, nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("process not killed on timeout")
	}
}

func TestCappedWriter(t *testing.T) {
	var c capped
	if n, err := c.Write(make([]byte, maxOutput)); err != nil || n != maxOutput {
		t.Fatalf("%d %v", n, err)
	}
	if _, err := c.Write([]byte("x")); err == nil {
		t.Fatal("over-limit write accepted")
	}
	var d capped
	if _, err := d.Write(make([]byte, maxOutput+1)); err == nil {
		t.Fatal("single oversize write accepted")
	}
	var b bytes.Buffer
	_ = b
}

func writeScript(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "s.sh")
	if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	return p
}

// ssh -J does not carry the command-line -o options to the jump hop
// (ssh_config(5), ProxyJump): the hop would fall back to the defaults, with no
// pinned host key. The jump is an explicit ProxyCommand carrying the pinning.
func TestJumpHopIsPinnedToo(t *testing.T) {
	f := &fake{fn: func(call) (Result, error) { return Result{Stdout: []byte("[]")}, nil }}
	h := newHost(t, "\nproxy_jump = \"j@bastion:2200\"\n", f)
	if _, err := h.List(context.Background()); err != nil {
		t.Fatal(err)
	}
	args := f.calls[0].args
	var pc string
	for i, a := range args {
		if a == "-J" {
			t.Fatalf("-J leaves the hop unpinned: %v", args)
		}
		if strings.HasPrefix(a, "ProxyCommand=") && i > 0 && args[i-1] == "-o" {
			pc = a
		}
	}
	for _, want := range []string{
		"ProxyCommand=ssh ", "-F /dev/null", "StrictHostKeyChecking=yes", "UserKnownHostsFile=/k/kh",
		"GlobalKnownHostsFile=/dev/null", "IdentityFile=/k/id", "IdentitiesOnly=yes", "-W %h:%p", "ssh://j@bastion:2200",
	} {
		if !strings.Contains(pc, want) {
			t.Errorf("ProxyCommand lacks %q: %s", want, pc)
		}
	}
}

func TestJumpChainAndQuoting(t *testing.T) {
	f := &fake{fn: func(call) (Result, error) { return Result{Stdout: []byte("[]")}, nil }}
	cfg, err := config.Parse([]byte(strings.Replace(cfgTOML, "/k/kh", "/k/it's 50%/kh", 1)+
		"\nproxy_jump = \"a@h1,b@h2\"\nssh_path = \"/opt/my ssh/ssh\"\n"), "/k")
	if err != nil {
		t.Fatal(err)
	}
	h := New(cfg, f)
	if _, err := h.List(context.Background()); err != nil {
		t.Fatal(err)
	}
	var pc string
	for _, a := range f.calls[0].args {
		if strings.HasPrefix(a, "ProxyCommand=") {
			pc = a
		}
	}
	// The last hop is reached through the first one, both pinned.
	if strings.Count(pc, "StrictHostKeyChecking=yes") != 2 || !strings.Contains(pc, "ssh://a@h1") ||
		!strings.Contains(pc, "ssh://b@h2") {
		t.Fatalf("chain: %s", pc)
	}
	if !strings.HasPrefix(pc, "ProxyCommand='/opt/my ssh/ssh' ") {
		t.Fatalf("ssh path not quoted: %s", pc)
	}
	// ssh expands %-tokens in a ProxyCommand and then again in the option
	// value the inner ssh reads: a literal % needs two doublings there, one in
	// the hop-less argv.
	if !strings.Contains(pc, `UserKnownHostsFile=/k/it'\''s 50%%%%/kh`) {
		t.Fatalf("path with quote and percent not escaped: %s", pc)
	}
	if !strings.Contains(strings.Join(f.calls[0].args, " "), "UserKnownHostsFile=/k/it's 50%%/kh") {
		t.Fatalf("argv path: %v", f.calls[0].args)
	}
}

// `launchctl remove` SIGTERMs the job (launchctl(1)) and `tart run` shuts the
// guest down cleanly only on SIGINT, so the VM is stopped BEFORE the job is
// removed; a relaunch in between is SIGTERMed by the remove and the second
// stop finds it already down.
func TestVMIsStoppedBeforeTheJobIsRemoved(t *testing.T) {
	for _, op := range []string{"stop", "delete"} {
		f := &fake{}
		h := newHost(t, "", f)
		var err error
		if op == "stop" {
			err = h.Stop(context.Background(), "vm")
		} else {
			err = h.Delete(context.Background(), "vm")
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := f.calls[0].remote(); got != "/opt/homebrew/bin/tart stop vm" {
			t.Fatalf("%s: first command %q, want the clean stop", op, got)
		}
		if got := f.calls[1].remote(); got != "/bin/launchctl remove garm.tart.vm" {
			t.Fatalf("%s: second command %q, want the job removal", op, got)
		}
	}
}

// "VM not running" from tart stop (the job already gone, or a stopped VM) is
// not an error; any other stop failure of Stop is.
func TestStopNotRunningIsNotAnError(t *testing.T) {
	notRunning := func(c call) (Result, error) {
		if strings.Contains(c.remote(), "tart stop") {
			return Result{}, &ExitError{Code: 1, Stderr: "VM \"vm\" is not running"}
		}
		return Result{}, nil
	}
	f := &fake{fn: notRunning}
	h := newHost(t, "", f)
	if err := h.Stop(context.Background(), "vm"); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := h.Delete(context.Background(), "vm"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	f.fn = func(c call) (Result, error) {
		if strings.Contains(c.remote(), "tart stop") {
			return Result{}, &ExitError{Code: 1, Stderr: "disk error"}
		}
		return Result{}, nil
	}
	if err := h.Stop(context.Background(), "vm"); err == nil {
		t.Fatal("a real stop failure was swallowed")
	}
}

// A job that survives launchctl remove is an error, retried once, and the
// VM is never deleted under a live job.
func TestSurvivingJobIsAnError(t *testing.T) {
	f := &fake{jobAlive: true}
	h := newHost(t, "", f)
	if err := h.Stop(context.Background(), "vm"); err == nil || !strings.Contains(err.Error(), "survived") {
		t.Fatalf("stop: %v", err)
	}
	removes := 0
	for _, c := range f.calls {
		if strings.Contains(c.remote(), "launchctl remove") {
			removes++
		}
	}
	if removes != 2 {
		t.Fatalf("%d removes, want 2 attempts", removes)
	}
	f.calls = nil
	if err := h.Delete(context.Background(), "vm"); err == nil {
		t.Fatal("delete with a surviving job must fail")
	}
	for _, c := range f.calls {
		if strings.Contains(c.remote(), "tart delete") {
			t.Fatal("VM deleted under a live job")
		}
	}
	// ssh itself failing on the check is an error, not "gone".
	f2 := &fake{fn: func(c call) (Result, error) {
		if strings.Contains(c.remote(), "launchctl remove") {
			return Result{}, nil
		}
		return Result{}, nil
	}}
	h2 := newHost(t, "", f2)
	f2.jobAlive = true
	f2.fn = func(c call) (Result, error) {
		if strings.Contains(c.remote(), "launchctl list") {
			return Result{}, &ExitError{Code: 255, Stderr: "ssh: connection refused"}
		}
		return Result{}, nil
	}
	if err := h2.Stop(context.Background(), "vm"); err == nil {
		t.Fatal("an unreadable job state was taken for gone")
	}
}

func TestWaitRunning(t *testing.T) {
	ctx := context.Background()
	lists := 0
	f := &fake{fn: func(call) (Result, error) {
		lists++
		if lists < 3 {
			return Result{Stdout: []byte(`[{"Name":"vm","Running":false},{"Name":"o","Running":true}]`)}, nil
		}
		return Result{Stdout: []byte(`[{"Name":"vm","State":"running"}]`)}, nil
	}}
	h := newHost(t, "", f)
	if err := h.WaitRunning(ctx, "vm"); err != nil || lists != 3 {
		t.Fatalf("wait: %v after %d lists", err, lists)
	}
	// Another VM running does not count.
	f.fn = func(call) (Result, error) { return Result{Stdout: []byte(`[{"Name":"o","Running":true}]`)}, nil }
	h = newHost(t, "\ncommand_timeout = \"2s\"\n", f)
	// The context bounds a wrong answer: without the deadline check the
	// loop would poll forever instead of failing here.
	short, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	h.SetSleep(func(ctx context.Context, _ time.Duration) error { return ctx.Err() })
	if err := h.WaitRunning(short, "vm"); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("never running: %v", err)
	}
	f.fn = func(call) (Result, error) { return Result{}, errors.New("ssh down") }
	if err := h.WaitRunning(ctx, "vm"); err == nil || !strings.Contains(err.Error(), "ssh down") {
		t.Fatalf("list error: %v", err)
	}
	f.fn = func(call) (Result, error) { return Result{Stdout: []byte("[]")}, nil }
	h.SetSleep(func(context.Context, time.Duration) error { return errors.New("cancelled") })
	if err := h.WaitRunning(ctx, "vm"); err == nil || err.Error() != "cancelled" {
		t.Fatalf("sleep error: %v", err)
	}
	calls := 0
	f.fn = func(call) (Result, error) {
		calls++
		return Result{Stdout: []byte(`[{"Name":"-bad","Running":true}]`)}, nil
	}
	if err := h.WaitRunning(ctx, "-bad"); err == nil || calls != 0 {
		t.Fatalf("invalid name: error %v after %d commands", err, calls)
	}
}
