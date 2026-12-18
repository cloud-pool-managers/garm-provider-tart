package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/cloud-pool-managers/garm-provider-tart/internal/host"
)

// seedLegacy adds a VM named the way v0.1.0 did: <vm_prefix><pool8>-<name>.
func seedLegacy(m *fakeMac, name string, running bool) string {
	vm := "garm-" + poolID[:8] + "-" + name
	m.vms[vm] = running
	return vm
}

// An upgrade from v0.1.0 must not leak the VMs it left behind: they resolve,
// delete, reap and list like any other VM of ours.
func TestLegacyVMIsResolvedAndDeleted(t *testing.T) {
	p, m := newProv(t, "")
	ctx := context.Background()
	vm := seedLegacy(m, "old", true)
	m.jobs[host.Label(vm)] = true
	got, err := p.GetInstance(ctx, vm)
	if err != nil || got.ProviderID != vm {
		t.Fatalf("get of a legacy VM: %v %+v", err, got)
	}
	if err := p.DeleteInstance(ctx, vm); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.vms[vm]; ok || m.jobs[host.Label(vm)] {
		t.Fatalf("legacy VM or job left: %v %v", m.vms, m.jobs)
	}
}

func TestLegacyStoppedVMIsReapedAtCreate(t *testing.T) {
	p, m := newProv(t, "")
	stale := seedLegacy(m, "stale", false)
	live := seedLegacy(m, "live", true)
	if _, err := p.CreateInstance(context.Background(), bootstrap("n1")); err != nil {
		t.Fatalf("create after reaping: %v", err)
	}
	if _, ok := m.vms[stale]; ok {
		t.Fatal("stale legacy VM not reaped")
	}
	if running, ok := m.vms[live]; !ok || !running {
		t.Fatal("a running legacy VM was touched")
	}
}

func TestLegacyVMsListedByPoolAndRemovedByRemoveAll(t *testing.T) {
	p, m := newProv(t, "")
	ctx := context.Background()
	vm := seedLegacy(m, "old", true)
	other := "garm-99999999-else"
	m.vms[other] = false
	list, err := p.ListInstances(ctx, poolID)
	if err != nil || len(list) != 1 || list[0].Name != "old" {
		t.Fatalf("list: %v %+v", err, list)
	}
	if err := p.RemoveAllInstances(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.vms[vm]; ok {
		t.Fatal("legacy VM survived RemoveAll")
	}
	if _, ok := m.vms[other]; !ok && !p.legacy(other) {
		t.Fatal("foreign VM removed")
	}
}

// The v0.1.0 shape, on both sides of every guard.
func TestLegacyShapeTable(t *testing.T) {
	p, _ := newProv(t, "")
	for name, want := range map[string]bool{
		"garm-11111111-x":          true,
		"garm-AbCd0189-x-y":        true,
		"garm-11111111-":           false, // nothing after the pool group
		"garm-11111111":            false, // no dash
		"garm-1111111-x":           false, // 7 characters
		"garm-111111111-x":         false, // 9 characters
		"garm-1111_111-x":          false, // not alphanumeric
		"garm-1111 111-x":          false,
		"garm-1111/111-x":          false,
		"garm-1111:111-x":          false,
		"garm-1111`111-x":          false,
		"garm-1111{111-x":          false,
		"garm-1111@111-x":          false,
		"garm-1111[111-x":          false,
		"garm-1111-111-x":          false,
		"garm-11111111-22222222-x": false, // another controller's shape
		"other-11111111-x":         false, // another prefix
		"":                         false,
	} {
		if got := p.legacy(name); got != want {
			t.Errorf("legacy(%q) = %v, want %v", name, got, want)
		}
	}
	for _, edge := range []string{"0", "9", "a", "z", "A", "Z"} {
		if !p.legacy("garm-" + strings.Repeat(edge, 8) + "-x") {
			t.Errorf("legacy with group %q refused", edge)
		}
	}
	for _, edge := range []string{"/", ":", "`", "{", "@", "["} {
		if p.legacy("garm-" + strings.Repeat(edge, 8) + "-x") {
			t.Errorf("legacy with group %q accepted", edge)
		}
	}
}

// Another controller's scoped VM has a second 8-character group: not legacy.
func TestOtherControllersVMIsNotLegacy(t *testing.T) {
	p, m := newProv(t, "")
	foreign := "garm-deadbeef-" + poolID[:8] + "-x"
	m.vms[foreign] = false
	if p.legacy(foreign) || p.mine(foreign) {
		t.Fatal("another controller's VM taken for ours")
	}
	if err := p.DeleteInstance(context.Background(), foreign); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.vms[foreign]; !ok {
		t.Fatal("foreign VM deleted")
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
