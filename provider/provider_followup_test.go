package provider

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/cloud-pool-managers/garm-provider-tart/internal/host"
	"github.com/cloud-pool-managers/garm-provider-tart/internal/lock"
)

// Two controllers on one Mac with the same vm_prefix must not see, reap or
// delete each other's VMs.
func TestOtherControllerIsInvisible(t *testing.T) {
	p, m := newProv(t, "")
	other := New(p.cfg, "another-controller", m)
	other.Host().SetSleep(func(context.Context, time.Duration) error { return nil })
	if p.scope() == other.scope() {
		t.Fatal("controllers share a scope")
	}
	ctx := context.Background()
	mine := seedOwned(p, m, "a", true)
	theirs := seedOwned(other, m, "b", false)

	if _, err := other.GetInstance(ctx, mine); err == nil {
		t.Fatal("another controller resolved our VM by its full name")
	}
	if _, err := other.GetInstance(ctx, "a"); err == nil {
		t.Fatal("another controller resolved our VM by its bare name")
	}
	list, err := other.ListInstances(ctx, poolID)
	if err != nil || len(list) != 1 || list[0].ProviderID != theirs {
		t.Fatalf("other's list: %v %v", list, err)
	}
	if err := other.DeleteInstance(ctx, mine); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.vms[mine]; !ok {
		t.Fatal("another controller deleted our VM")
	}
	if err := other.RemoveAllInstances(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.vms[mine]; !ok {
		t.Fatal("RemoveAllInstances of another controller removed our VM")
	}
	if _, ok := m.vms[theirs]; ok {
		t.Fatal("RemoveAllInstances left its own VM")
	}
	// Its create-time reaper does not touch our stopped VM either.
	m.vms[mine] = false
	if _, err := other.CreateInstance(ctx, bootstrap("c")); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.vms[mine]; !ok {
		t.Fatal("another controller's reaper deleted our stopped VM")
	}
	// And ours still resolves it.
	if err := p.RemoveAllInstances(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.vms[mine]; ok {
		t.Fatal("our RemoveAllInstances missed our VM")
	}
}

// Start holds the provider lock until the VM is seen running, like create: a
// parallel create's reaper must not take a booting VM for a stale one.
func TestStartHoldsTheLockUntilRunning(t *testing.T) {
	p, m := newProv(t, "")
	vm := seedOwned(p, m, "s", false)
	m.bootLists = 2
	var lockWasHeld bool
	p.Host().SetSleep(func(context.Context, time.Duration) error {
		pc, pcancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer pcancel()
		l, err := lock.Acquire(pc, p.cfg.LockFile, 20*time.Millisecond, 5*time.Millisecond)
		if err == nil {
			l.Release()
			return nil
		}
		if !strings.Contains(err.Error(), "another CreateInstance holds") {
			t.Errorf("want the lock-timeout error, got %v", err)
		}
		lockWasHeld = true
		return nil
	})
	if err := p.Start(context.Background(), vm); err != nil {
		t.Fatal(err)
	}
	if !lockWasHeld {
		t.Fatal("the lock was free while the VM was booting")
	}
	if !m.vms[vm] {
		t.Fatal("VM not running after Start")
	}
}

// Start fails, with the run log, when the VM never runs; and the lock is
// released afterwards.
func TestStartVMNeverRunning(t *testing.T) {
	p, m := newProv(t, "")
	vm := seedOwned(p, m, "s", false)
	m.noBoot = true
	m.runLog = "Error: no GUI session"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p.Host().SetSleep(func(ctx context.Context, _ time.Duration) error { return ctx.Err() })
	err := p.Start(ctx, vm)
	if err == nil || !strings.Contains(err.Error(), "no GUI session") {
		t.Fatalf("start: %v", err)
	}
	l, lerr := lock.Acquire(context.Background(), p.cfg.LockFile, 50*time.Millisecond, 5*time.Millisecond)
	if lerr != nil {
		t.Fatalf("lock leaked by Start: %v", lerr)
	}
	l.Release()
}

// A job that survives its removal fails DeleteInstance and the VM is kept
// (so GARM or the reaper retries) instead of being deleted under a live job.
func TestDeleteWithSurvivingJobKeepsTheVM(t *testing.T) {
	p, m := newProv(t, "")
	vm := seedOwned(p, m, "j", true)
	m.jobs[host.Label(vm)] = true
	m.stubborn = 2
	if err := p.DeleteInstance(context.Background(), vm); err == nil {
		t.Fatal("delete succeeded with a surviving job")
	}
	if _, ok := m.vms[vm]; !ok {
		t.Fatal("the VM was deleted under a live job")
	}
	// The retry (job now removable) completes.
	if err := p.DeleteInstance(context.Background(), vm); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.vms[vm]; ok || len(m.jobs) != 0 {
		t.Fatalf("not cleaned: %v %v", m.vms, m.jobs)
	}
}

// A lock that cannot be taken fails create and Start before any VM command.
func TestLockTimeoutRefusesCreateAndStart(t *testing.T) {
	p, m := newProv(t, "")
	vm := seedOwned(p, m, "s", false)
	held, err := lock.Acquire(context.Background(), p.cfg.LockFile, time.Second, 5*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	p.cfg.LockTimeout.Duration = 100 * time.Millisecond
	// A bounded context: were the lock deadline lost, the test fails by
	// assertion at 5 s instead of waiting for ever.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := p.CreateInstance(ctx, bootstrap("c")); err == nil || !strings.Contains(err.Error(), "provider lock") {
		t.Fatalf("create: %v", err)
	}
	if err := p.Start(ctx, vm); err == nil || !strings.Contains(err.Error(), "provider lock") {
		t.Fatalf("start: %v", err)
	}
	if len(m.jobs) != 0 {
		t.Fatalf("a job was submitted without the lock: %v", m.jobs)
	}
}

// A failing launchctl submit fails Start.
func TestStartSubmitFailure(t *testing.T) {
	p, m := newProv(t, "")
	vm := seedOwned(p, m, "s", false)
	m.failVerbs = map[string]bool{"launchctl-submit": true}
	if err := p.Start(context.Background(), vm); err == nil {
		t.Fatal("submit failure swallowed")
	}
	// Only the resolve listed the VMs: a failed submit does not go on to wait.
	if n := m.count("tart list"); n != 1 {
		t.Fatalf("%d tart list calls, want 1 (no WaitRunning after a failed submit)", n)
	}
}

// A name outside our scope is returned as is, even when it has the shape
// <8 chars>-<name>.
func TestBareNameLeavesForeignNamesAlone(t *testing.T) {
	p, _ := newProv(t, "")
	if got := p.bareName("abcdefgh-foo"); got != "abcdefgh-foo" {
		t.Fatalf("%q", got)
	}
	if got := p.bareName(p.scope() + "11111111-foo"); got != "foo" {
		t.Fatalf("%q", got)
	}
}
