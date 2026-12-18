package provider

import (
	"context"
	"testing"

	"github.com/cloud-pool-managers/garm-provider-tart/internal/host"
)

// An operator's own VM, or a v0.1.0-named one, shares the prefix but not the
// controller hash: the reaper, RemoveAll, resolve and List never touch it.
func TestOperatorVMsAreNeverTouched(t *testing.T) {
	for _, name := range []string{"garm-sonoma14-base", "garm-11111111-old", "garm-deadbeef-11111111-x"} {
		for _, running := range []bool{false, true} {
			p, m := newProv(t, "")
			ctx := context.Background()
			m.vms[name] = running
			if p.owned(name) {
				t.Fatalf("%s taken for ours", name)
			}
			// The reaper (a create) must leave it, and a running one counts
			// towards the licence cap like any foreign VM.
			if _, err := p.CreateInstance(ctx, bootstrap("n1")); err != nil {
				t.Fatalf("%s running=%v: create: %v", name, running, err)
			}
			if err := p.RemoveAllInstances(ctx); err != nil {
				t.Fatal(err)
			}
			if r, ok := m.vms[name]; !ok || r != running {
				t.Fatalf("%s running=%v was deleted or stopped: %v", name, running, m.vms)
			}
			if err := p.DeleteInstance(ctx, name); err != nil {
				t.Fatal(err)
			}
			if _, ok := m.vms[name]; !ok {
				t.Fatalf("%s deleted by DeleteInstance", name)
			}
			list, err := p.ListInstances(ctx, poolID)
			if err != nil {
				t.Fatal(err)
			}
			for _, i := range list {
				if i.ProviderID == name {
					t.Fatalf("%s listed", name)
				}
			}
		}
	}
}

// Start on a VM that already runs must not touch launchd (the leftover-label
// removal would kill it).
func TestStartOfARunningVMIssuesNoLaunchctl(t *testing.T) {
	p, m := newProv(t, "")
	vm := seedOwned(p, m, "r", true)
	m.jobs[host.Label(vm)] = true
	if err := p.Start(context.Background(), vm); err != nil {
		t.Fatal(err)
	}
	if m.count("launchctl") != 0 || !m.vms[vm] || !m.jobs[host.Label(vm)] {
		t.Fatalf("running VM disturbed: %v", m.remotes)
	}
}

// A failed create deletes its VM with a context sized for a full delete, even
// when the job removal needs retries.
func TestFailureCleanupSurvivesAStubbornJob(t *testing.T) {
	p, m := newProv(t, "")
	m.failExec = true
	m.stubborn = 1
	if _, err := p.CreateInstance(context.Background(), bootstrap("n1")); err == nil {
		t.Fatal("expected the bootstrap failure")
	}
	if len(m.vms) != 0 || len(m.jobs) != 0 {
		t.Fatalf("cleanup incomplete: %v %v", m.vms, m.jobs)
	}
}
