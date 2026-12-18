package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	gerrors "github.com/cloudbase/garm-provider-common/errors"
	"github.com/cloudbase/garm-provider-common/params"

	"github.com/cloud-pool-managers/garm-provider-tart/internal/config"
	"github.com/cloud-pool-managers/garm-provider-tart/internal/host"
)

const (
	poolID  = "11111111-2222-3333-4444-555555555555"
	secret  = "s3cr3t-instance-token"
	tartBin = "/opt/homebrew/bin/tart"
)

type call struct {
	Name  string
	Args  []string
	Stdin []byte
}

// fakeMac simulates ssh + tart on the dedicated Mac. The ssh argv is parsed
// exactly as a remote shell would split it.
type fakeMac struct {
	mu       sync.Mutex
	vms      map[string]bool // name -> running
	calls    []call
	noIP     bool
	agentBad int // exec /usr/bin/true fails this many times
	failExec bool
	scripts  [][]byte
	remotes  []string
	// failVerbs makes every `tart <verb>` fail (error injection).
	failVerbs map[string]bool
	jobs      map[string]bool // launchd labels submitted
	cloneLate bool            // clone registers the VM but reports failure
	noBoot    bool            // launchctl submit succeeds but the VM never runs
	runLog    string          // what `tail` of the run log returns
	// bootLists: the next submitted VM is listed "not running" this many
	// times before it runs (submit returns before `tart run` holds the VM).
	bootLists int
	booting   map[string]int
	// stubborn: the next N `launchctl remove` of an existing job fail and
	// leave it in place.
	stubborn int
}

func newMac() *fakeMac { return &fakeMac{vms: map[string]bool{}, jobs: map[string]bool{}} }

func (m *fakeMac) Run(_ context.Context, name string, args []string, stdin []byte) (host.Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, call{name, append([]string(nil), args...), stdin})
	remote := args[len(args)-1]
	m.remotes = append(m.remotes, remote)
	f := strings.Fields(remote)
	fail := func(s string) (host.Result, error) { return host.Result{}, &host.ExitError{Code: 1, Stderr: s} }
	switch f[0] {
	case "/bin/mkdir", "/bin/rm", "/usr/bin/tee", "/bin/mv":
		return host.Result{}, nil
	case "/usr/bin/tail":
		return host.Result{Stdout: []byte(m.runLog)}, nil
	case "/bin/launchctl":
		if m.failVerbs["launchctl-"+f[1]] {
			return fail("injected launchctl " + f[1] + " failure")
		}
		switch f[1] {
		case "list":
			if !m.jobs[f[2]] {
				return host.Result{}, &host.ExitError{Code: 113, Stderr: "Could not find service"}
			}
		case "remove":
			if m.stubborn > 0 && m.jobs[f[2]] {
				m.stubborn--
				return host.Result{}, nil
			}
			delete(m.jobs, f[2])
		case "submit":
			// launchctl submit -l LABEL -o LOG -e LOG -- tart run --no-graphics NAME
			m.jobs[f[3]] = true
			if _, ok := m.vms[f[len(f)-1]]; ok && !m.noBoot {
				if m.bootLists > 0 {
					if m.booting == nil {
						m.booting = map[string]int{}
					}
					m.booting[f[len(f)-1]] = m.bootLists
					m.bootLists = 0
				} else {
					m.vms[f[len(f)-1]] = true
				}
			}
		}
		return host.Result{}, nil
	}
	if f[0] != tartBin {
		return host.Result{}, &host.ExitError{Code: 127, Stderr: "not tart"}
	}
	if m.cloneLate && f[1] == "clone" {
		// The remote clone finishes although the local ssh reports failure.
		m.vms[f[3]] = false
		return fail("ssh killed")
	}
	if m.failVerbs[f[1]] {
		return fail("injected " + f[1] + " failure")
	}
	switch f[1] {
	case "list":
		type row struct {
			Name    string
			Running bool
			State   string
		}
		rows := []row{}
		for n, r := range m.vms {
			st := "stopped"
			if r {
				st = "running"
			}
			rows = append(rows, row{n, r, st})
		}
		for n, left := range m.booting {
			if left--; left <= 0 {
				delete(m.booting, n)
				if _, ok := m.vms[n]; ok {
					m.vms[n] = true // visible as running from the next list
				}
			} else {
				m.booting[n] = left
			}
		}
		b, _ := json.Marshal(rows)
		return host.Result{Stdout: b}, nil
	case "clone":
		m.vms[f[3]] = false
	case "set":
		if _, ok := m.vms[f[2]]; !ok {
			return fail("no such vm")
		}
	case "ip":
		if m.noIP || !m.vms[f[len(f)-1]] {
			return fail("no ip")
		}
		return host.Result{Stdout: []byte("192.168.64.7\n")}, nil
	case "exec":
		if f[2] == "-i" {
			if m.failExec {
				return fail("bootstrap failed")
			}
			m.scripts = append(m.scripts, stdin)
			return host.Result{}, nil
		}
		if m.agentBad > 0 {
			m.agentBad--
			return fail("agent not ready")
		}
	case "stop":
		if _, ok := m.vms[f[2]]; ok {
			m.vms[f[2]] = false
		}
	case "delete":
		if _, ok := m.vms[f[2]]; !ok {
			return fail("no such vm")
		}
		delete(m.vms, f[2])
	default:
		return fail("unknown")
	}
	return host.Result{}, nil
}

func testCfg(t *testing.T, extra string) *config.Config {
	t.Helper()
	dir := t.TempDir()
	toml := fmt.Sprintf(`
host = "127.0.0.1"
port = 2222
user = "tartrunner"
key_file = %q
known_hosts_file = %q
base_image = "ghcr.io/cirruslabs/macos-sequoia-base:latest"
ip_timeout = "3s"
agent_timeout = "3s"
poll_interval = "1s"
command_timeout = "5s"
lock_timeout = "2s"
%s
`, filepath.Join(dir, "id"), filepath.Join(dir, "kh"), extra)
	c, err := config.Parse([]byte(toml), dir)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newProv(t *testing.T, extra string) (*Provider, *fakeMac) {
	t.Helper()
	m := newMac()
	p := New(testCfg(t, extra), "ctrl", m)
	p.Host().SetSleep(func(context.Context, time.Duration) error { return nil })
	return p, m
}

func sp(s string) *string { return &s }

func bootstrap(name string) params.BootstrapInstance {
	return params.BootstrapInstance{
		Name:          name,
		PoolID:        poolID,
		OSType:        params.Darwin,
		OSArch:        params.Arm64,
		MetadataURL:   "https://garm.example.org/api/v1/metadata",
		CallbackURL:   "https://garm.example.org/api/v1/callbacks",
		InstanceToken: secret,
		RepoURL:       "https://github.com/org/repo",
		Labels:        []string{"self-hosted", "macos", "arm64"},
		Tools: []params.RunnerApplicationDownload{{
			OS:           sp("osx"),
			Architecture: sp("arm64"),
			DownloadURL:  sp("https://github.com/actions/runner/releases/download/v2.300.0/actions-runner-osx-arm64-2.300.0.tar.gz"),
			Filename:     sp("actions-runner-osx-arm64-2.300.0.tar.gz"),
		}},
		JitConfigEnabled: true,
	}
}

func (m *fakeMac) count(sub string) int {
	n := 0
	for _, r := range m.remotes {
		if strings.Contains(r, sub) {
			n++
		}
	}
	return n
}

func TestCreateGetListDeleteLifecycle(t *testing.T) {
	p, m := newProv(t, "")
	ctx := context.Background()
	inst, err := p.CreateInstance(ctx, bootstrap("garm-abc"))
	if err != nil {
		t.Fatal(err)
	}
	want := p.scope() + "11111111-garm-abc"
	if inst.ProviderID != want || inst.Status != params.InstanceRunning || inst.OSType != params.Darwin ||
		len(inst.Addresses) != 1 || inst.Addresses[0].Address != "192.168.64.7" {
		t.Fatalf("unexpected instance %+v", inst)
	}
	if m.count("clone ghcr.io/cirruslabs/macos-sequoia-base:latest "+want) != 1 ||
		m.count("set "+want+" --cpu 4 --memory 16384") != 1 ||
		m.count("/logs/wrapper-") < 1 || m.count(".sh garm.tart."+want+" /bin/launchctl ") != 1 || m.count("exec -i "+want+" /bin/bash -s") != 1 {
		t.Fatalf("missing tart commands: %v", m.remotes)
	}
	got, err := p.GetInstance(ctx, want)
	if err != nil || got.ProviderID != want || got.Status != params.InstanceRunning {
		t.Fatalf("get: %+v %v", got, err)
	}
	// GARM may pass the bare instance name.
	if _, err := p.GetInstance(ctx, "garm-abc"); err != nil {
		t.Fatalf("get by bare name: %v", err)
	}
	list, err := p.ListInstances(ctx, poolID)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %+v %v", list, err)
	}
	if other, _ := p.ListInstances(ctx, "99999999-2222-3333-4444-555555555555"); len(other) != 0 {
		t.Fatalf("other pool sees %v", other)
	}
	if err := p.Stop(ctx, want, false); err != nil {
		t.Fatal(err)
	}
	if g, _ := p.GetInstance(ctx, want); g.Status != params.InstanceStopped {
		t.Fatalf("status after stop %v", g.Status)
	}
	if err := p.Start(ctx, want); err != nil {
		t.Fatal(err)
	}
	if !m.vms[want] {
		t.Fatal("vm not running after start")
	}
	if err := p.DeleteInstance(ctx, want); err != nil {
		t.Fatal(err)
	}
	if len(m.vms) != 0 {
		t.Fatalf("vm left: %v", m.vms)
	}
}

func TestSecretOnlyOnStdinNeverArgv(t *testing.T) {
	p, m := newProv(t, "")
	if _, err := p.CreateInstance(context.Background(), bootstrap("garm-abc")); err != nil {
		t.Fatal(err)
	}
	if len(m.scripts) != 1 || !strings.Contains(string(m.scripts[0]), secret) {
		t.Fatal("script with token not delivered on stdin")
	}
	for _, c := range m.calls {
		for _, a := range c.Args {
			if strings.Contains(a, secret) {
				t.Fatalf("token leaked in argv: %v", c.Args)
			}
		}
	}
}

func TestSSHPinning(t *testing.T) {
	p, m := newProv(t, `proxy_jump = "jump@10.0.0.1"`)
	if _, err := p.ListInstances(context.Background(), poolID); err != nil {
		t.Fatal(err)
	}
	a := strings.Join(m.calls[0].Args, " ")
	for _, w := range []string{
		"StrictHostKeyChecking=yes", "UserKnownHostsFile=", "GlobalKnownHostsFile=/dev/null",
		"BatchMode=yes", "-p 2222", "ProxyCommand=ssh ", "ssh://jump@10.0.0.1", "-- tartrunner@127.0.0.1", "IdentitiesOnly=yes",
	} {
		if !strings.Contains(a, w) {
			t.Errorf("ssh argv lacks %q: %s", w, a)
		}
	}
	if strings.Contains(a, "accept-new") || strings.Contains(a, "StrictHostKeyChecking=no") {
		t.Fatal("host key checking weakened")
	}
}

func TestLicenceCapRefusesThird(t *testing.T) {
	p, m := newProv(t, "")
	ctx := context.Background()
	for _, n := range []string{"garm-a", "garm-b"} {
		if _, err := p.CreateInstance(ctx, bootstrap(n)); err != nil {
			t.Fatal(err)
		}
	}
	_, err := p.CreateInstance(ctx, bootstrap("garm-c"))
	var nc *gerrors.NoCapacityError
	if !errors.As(err, &nc) {
		t.Fatalf("want NoCapacityError, got %T %v", err, err)
	}
	if !strings.Contains(err.Error(), "licence allows at most 2") {
		t.Fatalf("unclear message: %v", err)
	}
	if len(m.vms) != 2 || m.count("clone") != 2 {
		t.Fatalf("third VM was cloned: %v", m.vms)
	}
	// Deleting one frees a slot.
	if err := p.DeleteInstance(ctx, "garm-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateInstance(ctx, bootstrap("garm-c")); err != nil {
		t.Fatal(err)
	}
}

func TestForeignRunningVMCountsTowardsCap(t *testing.T) {
	p, m := newProv(t, "max_vms = 1")
	m.vms["someone-elses"] = true
	_, err := p.CreateInstance(context.Background(), bootstrap("garm-a"))
	var nc *gerrors.NoCapacityError
	if !errors.As(err, &nc) {
		t.Fatalf("want NoCapacityError, got %v", err)
	}
}

func TestMaxVMsAboveLicenceRejected(t *testing.T) {
	dir := t.TempDir()
	_, err := config.Parse([]byte(fmt.Sprintf(`host="h"
user="u"
key_file="%s/k"
known_hosts_file="%s/kh"
base_image="img"
max_vms = 3
`, dir, dir)), dir)
	if err == nil || !strings.Contains(err.Error(), "licence") {
		t.Fatalf("max_vms=3 accepted: %v", err)
	}
}

func TestNoIPTimesOutAndCleansUp(t *testing.T) {
	p, m := newProv(t, "")
	m.noIP = true
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := p.CreateInstance(ctx, bootstrap("garm-a"))
	if !errors.Is(err, host.ErrNoIP) {
		t.Fatalf("want ErrNoIP, got %v", err)
	}
	if len(m.vms) != 0 {
		t.Fatalf("failed VM not deleted: %v", m.vms)
	}
	if len(m.scripts) != 0 {
		t.Fatal("bootstrap ran without an IP")
	}
}

func TestAgentNeverReadyCleansUp(t *testing.T) {
	p, m := newProv(t, "")
	m.agentBad = 1 << 20
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := p.CreateInstance(ctx, bootstrap("garm-a")); err == nil ||
		!strings.Contains(err.Error(), "guest agent") {
		t.Fatalf("want guest agent error, got %v", err)
	}
	if len(m.vms) != 0 {
		t.Fatalf("VM left: %v", m.vms)
	}
}

func TestAgentEventuallyReady(t *testing.T) {
	p, m := newProv(t, "")
	m.agentBad = 1
	if _, err := p.CreateInstance(context.Background(), bootstrap("garm-a")); err != nil {
		t.Fatal(err)
	}
}

func TestBootstrapFailureCleansUp(t *testing.T) {
	p, m := newProv(t, "")
	m.failExec = true
	if _, err := p.CreateInstance(context.Background(), bootstrap("garm-a")); err == nil {
		t.Fatal("want error")
	}
	if len(m.vms) != 0 {
		t.Fatalf("VM left: %v", m.vms)
	}
}

func TestCancelledContextStillCleansUp(t *testing.T) {
	p, m := newProv(t, "")
	m.noIP = true
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// The context is dead before the clone even runs; whatever got created
	// must not survive.
	_, _ = p.CreateInstance(ctx, bootstrap("garm-a"))
	if len(m.vms) != 0 {
		t.Fatalf("VM left: %v", m.vms)
	}
}

func TestDeleteUnknownIsIdempotent(t *testing.T) {
	p, m := newProv(t, "")
	ctx := context.Background()
	if err := p.DeleteInstance(ctx, p.scope()+"11111111-ghost"); err != nil {
		t.Fatal(err)
	}
	if err := p.DeleteInstance(ctx, "ghost"); err != nil {
		t.Fatal(err)
	}
	if m.count(" delete ") != 0 {
		t.Fatal("delete issued for an unknown VM")
	}
	_, err := p.GetInstance(ctx, "ghost")
	var nf *gerrors.NotFoundError
	if !errors.As(err, &nf) {
		t.Fatalf("want NotFound, got %v", err)
	}
	if err := p.Stop(ctx, "ghost", true); !errors.As(err, &nf) {
		t.Fatalf("stop: want NotFound, got %v", err)
	}
}

func TestDeleteNeverTouchesForeignVMs(t *testing.T) {
	p, m := newProv(t, "")
	m.vms["precious-golden-image"] = false
	ctx := context.Background()
	if err := p.DeleteInstance(ctx, "precious-golden-image"); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.vms["precious-golden-image"]; !ok {
		t.Fatal("foreign VM deleted")
	}
	if err := p.RemoveAllInstances(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.vms["precious-golden-image"]; !ok {
		t.Fatal("RemoveAll deleted a foreign VM")
	}
}

func TestRemoveAllInstances(t *testing.T) {
	p, m := newProv(t, "")
	ctx := context.Background()
	for _, n := range []string{"garm-a", "garm-b"} {
		if _, err := p.CreateInstance(ctx, bootstrap(n)); err != nil {
			t.Fatal(err)
		}
	}
	m.vms["unrelated"] = false
	if err := p.RemoveAllInstances(ctx); err != nil {
		t.Fatal(err)
	}
	if len(m.vms) != 1 {
		t.Fatalf("want only the unrelated VM left, got %v", m.vms)
	}
}

func TestDuplicateName(t *testing.T) {
	p, _ := newProv(t, "")
	ctx := context.Background()
	if _, err := p.CreateInstance(ctx, bootstrap("garm-a")); err != nil {
		t.Fatal(err)
	}
	_, err := p.CreateInstance(ctx, bootstrap("garm-a"))
	if err == nil {
		t.Fatal("want conflict (or cap) error")
	}
}

func TestInjectionRejectedBeforeAnyVM(t *testing.T) {
	bad := map[string]func(*params.BootstrapInstance){
		"name":        func(b *params.BootstrapInstance) { b.Name = "a; rm -rf /" },
		"name-space":  func(b *params.BootstrapInstance) { b.Name = "a b" },
		"name-dash":   func(b *params.BootstrapInstance) { b.Name = "-oProxyCommand=x" },
		"pool":        func(b *params.BootstrapInstance) { b.PoolID = "x$(id)" },
		"callback":    func(b *params.BootstrapInstance) { b.CallbackURL = "https://x/\"; id; echo \"" },
		"metadata":    func(b *params.BootstrapInstance) { b.MetadataURL = "file:///etc/passwd" },
		"token":       func(b *params.BootstrapInstance) { b.InstanceToken = "a\"; id #" },
		"label":       func(b *params.BootstrapInstance) { b.Labels = []string{"ok", "x\"$(id)"} },
		"image":       func(b *params.BootstrapInstance) { b.Image = "evil/image:latest" },
		"image-shell": func(b *params.BootstrapInstance) { b.Image = "a;b" },
		"os":          func(b *params.BootstrapInstance) { b.OSType = params.Linux },
		"arch":        func(b *params.BootstrapInstance) { b.OSArch = params.Amd64 },
		"specs":       func(b *params.BootstrapInstance) { b.ExtraSpecs = json.RawMessage(`{"cpu":99}`) },
		"specs-key":   func(b *params.BootstrapInstance) { b.ExtraSpecs = json.RawMessage(`{"runner_install_template":"x"}`) },
		"group":       func(b *params.BootstrapInstance) { b.GitHubRunnerGroup = "g\"; id" },
		"download": func(b *params.BootstrapInstance) {
			b.Tools[0].DownloadURL = sp("https://x/a.tgz\"; id; \"")
		},
		"filename": func(b *params.BootstrapInstance) { b.Tools[0].Filename = sp("../../x") },
		"tempdl":   func(b *params.BootstrapInstance) { b.Tools[0].TempDownloadToken = sp("a b;c") },
		"sha":      func(b *params.BootstrapInstance) { b.Tools[0].SHA256Checksum = sp("zz") },
		"notool":   func(b *params.BootstrapInstance) { b.Tools[0].OS = sp("linux") },
		"ca":       func(b *params.BootstrapInstance) { b.CACertBundle = []byte("x\nGARM_CA_EOF\nid\n") },
	}
	for name, mut := range bad {
		t.Run(name, func(t *testing.T) {
			p, m := newProv(t, `allowed_images = ["ghcr.io/cirruslabs/other:1"]`)
			bp := bootstrap("garm-a")
			mut(&bp)
			if _, err := p.CreateInstance(context.Background(), bp); err == nil {
				t.Fatal("accepted")
			}
			if len(m.calls) != 0 {
				t.Fatalf("ssh was invoked for a rejected request: %v", m.remotes)
			}
		})
	}
}

func TestAllowedImageAccepted(t *testing.T) {
	p, m := newProv(t, `allowed_images = ["ghcr.io/cirruslabs/other:1"]`)
	bp := bootstrap("garm-a")
	bp.Image = "ghcr.io/cirruslabs/other:1"
	if _, err := p.CreateInstance(context.Background(), bp); err != nil {
		t.Fatal(err)
	}
	if m.count("clone ghcr.io/cirruslabs/other:1 ") != 1 {
		t.Fatal(m.remotes)
	}
}

func TestExtraSpecsApplied(t *testing.T) {
	p, m := newProv(t, "")
	bp := bootstrap("garm-a")
	bp.ExtraSpecs = json.RawMessage(`{"cpu":6,"memory_mb":8192,"disk_gb":120}`)
	if _, err := p.CreateInstance(context.Background(), bp); err != nil {
		t.Fatal(err)
	}
	if m.count("--cpu 6 --memory 8192 --disk-size 120") != 1 {
		t.Fatal(m.remotes)
	}
}

func TestScriptContent(t *testing.T) {
	bp := bootstrap("garm-a")
	s, err := RenderBootstrap(bp, "admin")
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"credentials/runner", "credentials/credentials_rsaparams", "main </dev/null", secret} {
		if !strings.Contains(string(s), w) {
			t.Errorf("script lacks %q", w)
		}
	}
	if strings.Contains(string(s), "set -x") {
		t.Error("script traces commands")
	}
	bp.JitConfigEnabled = false
	s, err = RenderBootstrap(bp, "admin")
	if err != nil || !strings.Contains(string(s), "--ephemeral") {
		t.Fatalf("non-JIT script: %v", err)
	}
}

func TestValidatePoolInfoAndSchemas(t *testing.T) {
	p, _ := newProv(t, "")
	ctx := context.Background()
	if err := p.ValidatePoolInfo(ctx, "", "x", "", `{"cpu":4}`); err != nil {
		t.Fatal(err)
	}
	if err := p.ValidatePoolInfo(ctx, "", "x", "", `{"cpu":4,"x":1}`); err == nil {
		t.Fatal("unknown key accepted")
	}
	if err := p.ValidatePoolInfo(ctx, "evil", "x", "", ``); err == nil {
		t.Fatal("disallowed image accepted")
	}
	for _, s := range []func(context.Context) (string, error){p.GetConfigJSONSchema, p.GetExtraSpecsJSONSchema} {
		out, err := s(ctx)
		var v map[string]any
		if err != nil || json.Unmarshal([]byte(out), &v) != nil {
			t.Fatalf("schema not JSON: %v", err)
		}
	}
	if vs := p.GetSupportedInterfaceVersions(ctx); len(vs) != 2 || p.GetVersion(ctx) == "" {
		t.Fatal(vs)
	}
}

func TestParseSpecBounds(t *testing.T) {
	c := testCfg(t, "")
	for _, bad := range []string{`{"cpu":0.5}`, `{"cpu":-1}`, `{"memory_mb":10}`, `{"disk_gb":99999}`, `{"cpu":1}{"cpu":2}`, `[1]`, `"x"`} {
		if _, err := ParseSpec([]byte(bad), c); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if s, err := ParseSpec(nil, c); err != nil || s.CPU != 4 || s.MemoryMB != 16384 {
		t.Fatalf("defaults: %+v %v", s, err)
	}
}

func TestLockSerialisesCreates(t *testing.T) {
	// Two providers sharing a lock file: the cap holds even when both
	// create concurrently.
	cfg := testCfg(t, "max_vms = 1")
	m := newMac()
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		p := New(cfg, "c", m)
		p.Host().SetSleep(func(context.Context, time.Duration) error { return nil })
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = p.CreateInstance(context.Background(), bootstrap(fmt.Sprintf("garm-%d", i)))
		}()
	}
	wg.Wait()
	ok := 0
	for _, e := range errs {
		if e == nil {
			ok++
		}
	}
	if ok != 1 || len(m.vms) != 1 {
		t.Fatalf("cap broken under concurrency: errs=%v vms=%v", errs, m.vms)
	}
}
