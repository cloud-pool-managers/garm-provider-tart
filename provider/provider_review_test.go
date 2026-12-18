package provider

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	gerrors "github.com/cloudbase/garm-provider-common/errors"

	"github.com/cloud-pool-managers/garm-provider-tart/internal/host"
)

// GARM matches provider instances to its database rows by Name (the
// bootstrap Name), so Name must be the bare name on create, get and list.
func TestInstanceNameIsTheGarmName(t *testing.T) {
	p, m := newProv(t, "")
	ctx := context.Background()
	pi, err := p.CreateInstance(ctx, bootstrap("garm-abc123"))
	if err != nil {
		t.Fatal(err)
	}
	vm := p.scope() + "11111111-garm-abc123"
	if pi.Name != "garm-abc123" || pi.ProviderID != vm {
		t.Fatalf("create: Name=%q ProviderID=%q", pi.Name, pi.ProviderID)
	}
	got, err := p.GetInstance(ctx, "garm-abc123")
	if err != nil || got.Name != "garm-abc123" || got.ProviderID != vm {
		t.Fatalf("get by bare name: %+v %v", got, err)
	}
	got, err = p.GetInstance(ctx, vm)
	if err != nil || got.Name != "garm-abc123" {
		t.Fatalf("get by provider id: %+v %v", got, err)
	}
	list, err := p.ListInstances(ctx, poolID)
	if err != nil || len(list) != 1 || list[0].Name != "garm-abc123" || list[0].ProviderID != vm {
		t.Fatalf("list: %+v %v", list, err)
	}
	if err := p.DeleteInstance(ctx, "garm-abc123"); err != nil || len(m.vms) != 0 {
		t.Fatalf("delete by bare name: %v %v", err, m.vms)
	}
	// A name without our shape is returned untouched.
	if got := p.bareName("garm-x"); got != "garm-x" {
		t.Fatalf("bareName(%q) = %q", "garm-x", got)
	}
}

func TestLifecycleStartsAndRemovesTheLaunchdJob(t *testing.T) {
	p, m := newProv(t, "")
	ctx := context.Background()
	if _, err := p.CreateInstance(ctx, bootstrap("j1")); err != nil {
		t.Fatal(err)
	}
	label := host.Label(p.scope() + "11111111-j1")
	if !m.jobs[label] {
		t.Fatalf("no launchd job submitted: %v", m.jobs)
	}
	if err := p.DeleteInstance(ctx, "j1"); err != nil {
		t.Fatal(err)
	}
	if len(m.jobs) != 0 {
		t.Fatalf("launchd job leaked: %v", m.jobs)
	}
}

// A remote `tart clone` can finish after the local ssh was killed: the VM
// exists although Clone reported failure, and must be deleted.
func TestCloneFailureDeletesAVMThatAppearedLate(t *testing.T) {
	p, m := newProv(t, "")
	m.cloneLate = true
	if _, err := p.CreateInstance(context.Background(), bootstrap("c1")); err == nil {
		t.Fatal("create succeeded")
	}
	if len(m.vms) != 0 || m.count("tart delete") == 0 {
		t.Fatalf("leaked after a failed clone: %v", m.vms)
	}
}

func TestResourcesFailureDeletesTheClone(t *testing.T) {
	p, m := newProv(t, "")
	m.failVerbs = map[string]bool{"set": true}
	if _, err := p.CreateInstance(context.Background(), bootstrap("s1")); err == nil {
		t.Fatal("create succeeded")
	}
	if len(m.vms) != 0 || m.count("tart delete") == 0 {
		t.Fatalf("leaked after a failed set: %v", m.vms)
	}
	if m.count("launchctl submit") != 0 {
		t.Fatal("started a VM whose resources could not be set")
	}
}

func TestSubmitFailureDeletesTheClone(t *testing.T) {
	p, m := newProv(t, "")
	m.failVerbs = map[string]bool{"launchctl-submit": true}
	if _, err := p.CreateInstance(context.Background(), bootstrap("s2")); err == nil || len(m.vms) != 0 {
		t.Fatalf("err=%v vms=%v", err, m.vms)
	}
}

// The duplicate is somebody else's VM: it must NOT be deleted by our
// cleanup, and GARM must see exit code 31 (ErrDuplicateEntity).
func TestDuplicateKeepsTheExistingVMAndIsExit31(t *testing.T) {
	p, m := newProv(t, "")
	vm := seedOwned(p, m, "dup", true)
	_, err := p.CreateInstance(context.Background(), bootstrap("dup"))
	if !errors.Is(err, gerrors.ErrDuplicateEntity) {
		t.Fatalf("not a duplicate error: %v", err)
	}
	if _, ok := m.vms[vm]; !ok || m.count("tart delete") != 0 || m.count("tart stop") != 0 {
		t.Fatalf("the existing VM was touched: %v", m.vms)
	}
}

func TestCapacityRefusalDeletesNothingAndClonesNothing(t *testing.T) {
	p, m := newProv(t, "")
	a := seedOwned(p, m, "a", true)
	b := seedOwned(p, m, "b", true)
	_, err := p.CreateInstance(context.Background(), bootstrap("c"))
	var nc *gerrors.NoCapacityError
	if !errors.As(err, &nc) {
		t.Fatalf("want NoCapacity: %v", err)
	}
	if len(m.vms) != 2 || m.count("tart delete") != 0 || m.count("tart clone") != 0 {
		t.Fatalf("a refusal must not touch the Mac: %v %v %v", a, b, m.vms)
	}
}

// Our stopped VMs count towards the cap when they cannot be reaped: a
// cloned-but-not-yet-running VM already holds a licence slot.
func TestUnreapableStoppedVMsCountTowardsTheCap(t *testing.T) {
	p, m := newProv(t, "")
	seedOwned(p, m, "a", false)
	seedOwned(p, m, "b", false)
	m.failVerbs = map[string]bool{"delete": true}
	_, err := p.CreateInstance(context.Background(), bootstrap("c"))
	var nc *gerrors.NoCapacityError
	if !errors.As(err, &nc) {
		t.Fatalf("want NoCapacity: %v", err)
	}
	if m.count("tart clone") != 0 {
		t.Fatal("cloned over the licence cap")
	}
}

// A stopped VM of ours found under the lock is stale (a SIGKILLed create, a
// GARM restart): it is reaped and its slot is reused. Foreign VMs, running
// or not, are never deleted.
func TestStaleOwnedVMIsReapedAtCreate(t *testing.T) {
	p, m := newProv(t, "")
	stale := seedOwned(p, m, "stale", false)
	live := seedOwned(p, m, "live", true)
	m.vms["other-vm"] = false
	if _, err := p.CreateInstance(context.Background(), bootstrap("n1")); err != nil {
		t.Fatalf("create after reaping: %v", err)
	}
	if _, ok := m.vms[stale]; ok {
		t.Fatal("stale VM not reaped")
	}
	if running, ok := m.vms[live]; !ok || !running {
		t.Fatal("a running VM of ours was touched")
	}
	if _, ok := m.vms["other-vm"]; !ok {
		t.Fatal("a foreign VM was deleted")
	}
	if m.jobs[host.Label(stale)] {
		t.Fatal("stale job left")
	}
}

func TestStopIsIdempotent(t *testing.T) {
	p, m := newProv(t, "")
	ctx := context.Background()
	vm := seedOwned(p, m, "s", false)
	if err := p.Stop(ctx, vm, false); err != nil || m.count("tart stop") != 0 {
		t.Fatalf("stop of a stopped VM: %v", err)
	}
	m.vms[vm] = true
	if err := p.Stop(ctx, vm, false); err != nil || m.vms[vm] || m.count("tart stop") != 2 {
		t.Fatalf("stop of a running VM: %v %v", err, m.vms)
	}
}

// With no IP the error carries the tail of the tart run log: the only
// symptom of a VM that never booted.
func TestNoIPErrorCarriesTheRunLog(t *testing.T) {
	p, m := newProv(t, "")
	m.noIP = true
	m.runLog = "Error: Virtualization.framework: no GUI session"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := p.CreateInstance(ctx, bootstrap("l1"))
	if err == nil || !strings.Contains(err.Error(), "no GUI session") {
		t.Fatalf("log tail missing: %v", err)
	}
	if len(m.vms) != 0 {
		t.Fatalf("leaked: %v", m.vms)
	}
}

func TestAgentTimeoutCarriesTheRunLog(t *testing.T) {
	p, m := newProv(t, "")
	m.agentBad = 1 << 30
	m.runLog = "agent log line"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := p.CreateInstance(ctx, bootstrap("l2"))
	if err == nil || !strings.Contains(err.Error(), "agent log line") {
		t.Fatalf("log tail missing: %v", err)
	}
}

func TestBootstrapChecksTheGuestUser(t *testing.T) {
	p, m := newProv(t, "")
	if _, err := p.CreateInstance(context.Background(), bootstrap("u1")); err != nil {
		t.Fatal(err)
	}
	s := string(m.scripts[0])
	if !strings.Contains(s, `[ "$(id -un)" = "admin" ]`) {
		t.Fatal("the script does not check the guest user")
	}
}

func TestRemoveAllRemovesJobsAndOnlyOurVMs(t *testing.T) {
	p, m := newProv(t, "")
	ctx := context.Background()
	if _, err := p.CreateInstance(ctx, bootstrap("r1")); err != nil {
		t.Fatal(err)
	}
	m.vms["other-vm"] = true
	if err := p.RemoveAllInstances(ctx); err != nil {
		t.Fatal(err)
	}
	if len(m.jobs) != 0 || len(m.vms) != 1 {
		t.Fatalf("jobs=%v vms=%v", m.jobs, m.vms)
	}
}

// firstIPHook runs a function just before the first `tart ip`, that is, once
// the creating process has released the provider lock.
type firstIPHook struct {
	host.Runner
	once sync.Once
	fn   func()
}

func (h *firstIPHook) Run(ctx context.Context, name string, args []string, stdin []byte) (host.Result, error) {
	if strings.Contains(args[len(args)-1], " ip ") {
		h.once.Do(h.fn)
	}
	return h.Runner.Run(ctx, name, args, stdin)
}

// `launchctl submit` returns before `tart run` holds the VM, so for a moment a
// VM that is being created is "not running". A parallel create reaping stale
// VMs must not delete it.
func TestReaperDoesNotDeleteAVMThatIsStillBooting(t *testing.T) {
	p, m := newProv(t, "")
	m.bootLists = 1 // the first VM is seen "not running" once after submit
	var nestedErr error
	other := New(p.cfg, "ctrl", m)
	other.Host().SetSleep(func(context.Context, time.Duration) error { return nil })
	hook := &firstIPHook{Runner: m}
	hook.fn = func() { _, nestedErr = other.CreateInstance(context.Background(), bootstrap("b1")) }
	first := New(p.cfg, "ctrl", hook)
	first.Host().SetSleep(func(context.Context, time.Duration) error { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	inst, err := first.CreateInstance(ctx, bootstrap("a1"))
	if err != nil {
		t.Fatalf("the first create was sabotaged by the second: %v", err)
	}
	if nestedErr != nil {
		t.Fatalf("second create: %v", nestedErr)
	}
	if _, ok := m.vms[inst.ProviderID]; !ok {
		t.Fatal("the VM that was booting was reaped")
	}
}

// A VM that never shows as running after submit fails the create, with the
// tail of its run log, and is deleted.
func TestVMNeverRunningFailsCreateWithTheLog(t *testing.T) {
	p, m := newProv(t, "")
	m.noBoot = true
	m.runLog = "Error: no GUI session"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// A sleeper that honours the context turns a deleted deadline check
	// into a failed assertion instead of an endless poll.
	p.Host().SetSleep(func(ctx context.Context, _ time.Duration) error { return ctx.Err() })
	_, err := p.CreateInstance(ctx, bootstrap("nb"))
	if err == nil || !strings.Contains(err.Error(), "no GUI session") || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("error: %v", err)
	}
	if len(m.vms) != 0 {
		t.Fatalf("leaked: %v", m.vms)
	}
}
