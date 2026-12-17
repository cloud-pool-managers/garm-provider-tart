package provider

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gerrors "github.com/cloudbase/garm-provider-common/errors"
)

func isBadRequest(err error) bool {
	var br *gerrors.BadRequestError
	return errors.As(err, &br)
}

func isNotFound(err error) bool {
	var nf *gerrors.NotFoundError
	return errors.As(err, &nf)
}

func TestNewFromFile(t *testing.T) {
	if p, err := NewFromFile(filepath.Join(t.TempDir(), "missing.toml"), "ctrl"); err == nil || p != nil {
		t.Fatalf("missing config: p=%v err=%v", p, err)
	}
	dir := t.TempDir()
	toml := "host = \"127.0.0.1\"\nport = 2222\nuser = \"u\"\n" +
		"key_file = \"" + filepath.Join(dir, "id") + "\"\n" +
		"known_hosts_file = \"" + filepath.Join(dir, "kh") + "\"\n" +
		"base_image = \"ghcr.io/cirruslabs/macos-sequoia-base:latest\"\n"
	path := filepath.Join(dir, "provider.toml")
	if err := os.WriteFile(path, []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := NewFromFile(path, "ctrl")
	if err != nil || p == nil {
		t.Fatalf("valid config: p=%v err=%v", p, err)
	}
}

func TestVMNameDerivationMessages(t *testing.T) {
	p, _ := newProv(t, "")
	if _, err := p.vmName("a;bcdefgh-2222", "x"); err == nil || !strings.Contains(err.Error(), "pool id") {
		t.Fatalf("bad pool id: %v", err)
	}
	if _, err := p.vmName(poolID, "-x"); err == nil || !strings.Contains(err.Error(), "vm name") || strings.Contains(err.Error(), "derived") {
		t.Fatalf("option-like name: %v", err)
	}
	if vm, err := p.vmName(poolID, "ok"); err != nil || !strings.HasSuffix(vm, "11111111-ok") {
		t.Fatalf("good name: %q %v", vm, err)
	}
}

func TestVMNameGuards(t *testing.T) {
	p, m := newProv(t, "")
	ctx := context.Background()

	bp := bootstrap("x")
	bp.PoolID = "a;bcdefgh-2222-3333-4444-555555555555"
	if _, err := p.CreateInstance(ctx, bp); !isBadRequest(err) {
		t.Fatalf("bad pool id: %v", err)
	}

	bp = bootstrap("-x")
	_, err := p.CreateInstance(ctx, bp)
	if !isBadRequest(err) || !strings.Contains(err.Error(), "vm name") {
		t.Fatalf("option-like name: %v", err)
	}

	bp = bootstrap(strings.Repeat("a", 62))
	_, err = p.CreateInstance(ctx, bp)
	if !isBadRequest(err) || !strings.Contains(err.Error(), "derived VM name") {
		t.Fatalf("too long: %v", err)
	}
	if m.count("tart") != 0 {
		t.Fatalf("a refused request reached the Mac: %d calls", m.count("tart"))
	}
}

func seedOwned(p *Provider, m *fakeMac, name string, running bool) string {
	vm := p.cfg.VMPrefix + "11111111-" + name
	m.vms[vm] = running
	return vm
}

func TestOptionLikeInstanceIDRefused(t *testing.T) {
	p, m := newProv(t, "")
	ctx := context.Background()
	for label, err := range map[string]error{
		"delete": p.DeleteInstance(ctx, "-rf"),
		"stop":   p.Stop(ctx, "-rf", false),
		"start":  p.Start(ctx, "-rf"),
		"get":    func() error { _, e := p.GetInstance(ctx, "-rf"); return e }(),
	} {
		if !isBadRequest(err) || !strings.Contains(err.Error(), "invalid instance id") {
			t.Errorf("%s: %v", label, err)
		}
	}
	if m.count("tart") != 0 {
		t.Fatalf("calls reached the Mac: %d", m.count("tart"))
	}
}

func TestListFailureIsReturned(t *testing.T) {
	p, m := newProv(t, "")
	ctx := context.Background()
	vm := seedOwned(p, m, "a", true)
	m.failVerbs = map[string]bool{"list": true}

	check := func(label string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: nil error on a failed list", label)
		} else if isNotFound(err) {
			t.Errorf("%s: a failed list was reported as NotFound", label)
		}
	}
	check("delete", p.DeleteInstance(ctx, vm))
	_, err := p.GetInstance(ctx, vm)
	check("get", err)
	check("stop", p.Stop(ctx, vm, false))
	check("start", p.Start(ctx, vm))
	check("removeall", p.RemoveAllInstances(ctx))
	_, err = p.ListInstances(ctx, poolID)
	check("list", err)

	_, err = p.CreateInstance(ctx, bootstrap("fresh"))
	check("create", err)
	if m.count("tart clone") != 0 {
		t.Fatal("cloned although the VM list could not be read")
	}
	if len(m.vms) != 1 {
		t.Fatalf("vms changed on failed list: %d", len(m.vms))
	}
}

func TestListInstancesBadPoolID(t *testing.T) {
	p, _ := newProv(t, "")
	if _, err := p.ListInstances(context.Background(), "a;bcdefgh-2222"); !isBadRequest(err) {
		t.Fatalf("bad pool id: %v", err)
	}
}

func TestStartUnknownIsNotFound(t *testing.T) {
	p, m := newProv(t, "")
	err := p.Start(context.Background(), "nope")
	if !isNotFound(err) {
		t.Fatalf("start unknown: %v", err)
	}
	if m.count("tart run") != 0 {
		t.Fatal("run sent for an unknown instance")
	}
}

func TestRunFailureCleansUp(t *testing.T) {
	p, m := newProv(t, "")
	m.failVerbs = map[string]bool{"launchctl-submit": true}
	_, err := p.CreateInstance(context.Background(), bootstrap("r1"))
	if err == nil {
		t.Fatal("create succeeded although run failed")
	}
	// The submit error is returned as is: the create must not go on to wait
	// for a VM that was never started.
	if strings.Contains(err.Error(), "not running") {
		t.Fatalf("waited for a VM whose start failed: %v", err)
	}
	if len(m.vms) != 0 {
		t.Fatalf("leaked vms: %v", m.vms)
	}
	if m.count("tart ip") != 0 {
		t.Fatal("went on to wait for an IP after run failed")
	}
}

func TestCloneFailureLeavesNothing(t *testing.T) {
	p, m := newProv(t, "")
	m.failVerbs = map[string]bool{"clone": true}
	if _, err := p.CreateInstance(context.Background(), bootstrap("c1")); err == nil {
		t.Fatal("create succeeded although clone failed")
	}
	if m.count("tart set") != 0 || len(m.vms) != 0 {
		t.Fatalf("set=%d vms=%d", m.count("tart set"), len(m.vms))
	}
}

func TestLockFailureRefusesCreate(t *testing.T) {
	p, m := newProv(t, "")
	p.cfg.LockFile = filepath.Join(t.TempDir(), "no-such-dir", "lock")
	p.cfg.LockTimeout.Duration = 100 * time.Millisecond
	p.cfg.PollInterval.Duration = 10 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := p.CreateInstance(ctx, bootstrap("l1"))
	if err == nil || !strings.Contains(err.Error(), "waiting for the provider lock") {
		t.Fatalf("lock failure: %v", err)
	}
	if m.count("tart") != 0 {
		t.Fatal("the Mac was touched without the lock")
	}
}

func TestCARefusals(t *testing.T) {
	bp := bootstrap("ca1")
	bp.CACertBundle = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("k")})
	if _, err := RenderBootstrap(bp, "admin"); err == nil || !strings.Contains(err.Error(), "unexpected PEM block") {
		t.Fatalf("non-certificate block: %v", err)
	}
	bp.CACertBundle = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("garbage")})
	if _, err := RenderBootstrap(bp, "admin"); err == nil || !strings.Contains(err.Error(), "CA bundle:") {
		t.Fatalf("garbage certificate: %v", err)
	}
}

func TestRenderBootstrapGuards(t *testing.T) {
	bp := bootstrap("g1")
	bp.Tools = nil
	if _, err := RenderBootstrap(bp, "admin"); err == nil || !strings.Contains(err.Error(), "no osx/arm64") {
		t.Fatalf("no tools: %v", err)
	}

	bp = bootstrap("-x")
	if _, err := RenderBootstrap(bp, "admin"); err == nil || !strings.Contains(err.Error(), "vm name") {
		t.Fatalf("option-like name: %v", err)
	}

	bp = bootstrap("g2")
	bp.JitConfigEnabled = false
	bp.RepoURL = "not a url; rm -rf /"
	if _, err := RenderBootstrap(bp, "admin"); err == nil {
		t.Fatal("bad repo url accepted without JIT")
	}
	bp.RepoURL = "https://github.com/org/repo"
	if _, err := RenderBootstrap(bp, "admin"); err != nil {
		t.Fatalf("good repo url refused: %v", err)
	}
}

func TestLabelCountBound(t *testing.T) {
	mk := func(n int) []string {
		l := make([]string, n)
		for i := range l {
			l[i] = "l"
		}
		return l
	}
	bp := bootstrap("lab")
	bp.Labels = mk(64)
	if _, err := RenderBootstrap(bp, "admin"); err != nil {
		t.Fatalf("64 labels: %v", err)
	}
	bp.Labels = mk(65)
	if _, err := RenderBootstrap(bp, "admin"); err == nil || !strings.Contains(err.Error(), "too many labels") {
		t.Fatalf("65 labels: %v", err)
	}
}

func TestSpecSizeBound(t *testing.T) {
	cfg := testCfg(t, "")
	pad := func(n int) []byte { return append([]byte("{}"), bytes.Repeat([]byte(" "), n-2)...) }
	if _, err := ParseSpec(pad(maxSpecBytes), cfg); err != nil {
		t.Fatalf("at the bound: %v", err)
	}
	if _, err := ParseSpec(pad(maxSpecBytes+1), cfg); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("over the bound: %v", err)
	}
}
