// Package provider implements the GARM external provider interface
// (v0.1.0 and v0.1.1) on top of Tart VMs reached over SSH.
package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	gerrors "github.com/cloudbase/garm-provider-common/errors"
	"github.com/cloudbase/garm-provider-common/params"

	"github.com/cloud-pool-managers/garm-provider-tart/internal/config"
	"github.com/cloud-pool-managers/garm-provider-tart/internal/host"
	"github.com/cloud-pool-managers/garm-provider-tart/internal/lock"
	"github.com/cloud-pool-managers/garm-provider-tart/internal/safe"
)

// Version is overridden at link time.
var Version = "v0.0.0-unknown"

// Provider is the Tart-over-SSH provider.
type Provider struct {
	cfg          *config.Config
	controllerID string
	host         *host.Host
}

// New builds a Provider from an already validated config.
func New(cfg *config.Config, controllerID string, r host.Runner) *Provider {
	return &Provider{cfg: cfg, controllerID: controllerID, host: host.New(cfg, r)}
}

// NewFromFile loads the TOML provider config and builds a Provider that
// shells out to the real ssh.
func NewFromFile(path, controllerID string) (*Provider, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	return New(cfg, controllerID, host.OSRunner{}), nil
}

// Host exposes the transport (tests).
func (p *Provider) Host() *host.Host { return p.host }

// scope is the part of every VM name that is ours: prefix + 8 hex chars of
// the SHA-256 of the controller ID + "-". Two GARM controllers sharing one
// Mac (and one vm_prefix) therefore never resolve, list, reap or delete each
// other's VMs.
func (p *Provider) scope() string {
	sum := sha256.Sum256([]byte(p.controllerID))
	return p.cfg.VMPrefix + hex.EncodeToString(sum[:4]) + "-"
}

// vmName derives the VM name: scope + first 8 chars of the pool ID + "-" +
// the GARM-chosen instance name. The pool part lets ListInstances filter by
// pool without any state file.
func (p *Provider) vmName(poolID, name string) (string, error) {
	if err := safe.PoolID(poolID); err != nil {
		return "", err
	}
	if err := safe.VMName(name); err != nil {
		return "", err
	}
	vm := p.scope() + poolID[:8] + "-" + name
	if err := safe.VMName(vm); err != nil {
		return "", fmt.Errorf("derived VM name: %w", err)
	}
	return vm, nil
}

// owned reports whether the VM belongs to this controller (not merely to
// this prefix).
func (p *Provider) owned(name string) bool { return strings.HasPrefix(name, p.scope()) }

// groupDash reports whether s starts with 8 alphanumeric characters and a dash.
func groupDash(s string) bool {
	if len(s) < 9 || s[8] != '-' {
		return false
	}
	for i := 0; i < 8; i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// legacy reports whether the name has the v0.1.0 shape
// `<vm_prefix><pool8>-<name>` (no controller hash). Another controller's VM
// (`<vm_prefix><hash8>-<pool8>-<name>`) has a second 8-character group and is
// NOT legacy: a GARM instance name never starts with one.
func (p *Provider) legacy(name string) bool {
	rest, ok := strings.CutPrefix(name, p.cfg.VMPrefix)
	if !ok || !groupDash(rest) || len(rest) == 9 {
		return false
	}
	return !groupDash(rest[9:])
}

// mine is owned or legacy: every VM this controller must resolve, reap and
// count, so that an upgrade from v0.1.0 leaks none.
func (p *Provider) mine(name string) bool { return p.owned(name) || p.legacy(name) }

// resolve maps GARM's instance argument (ProviderID = VM name, or the bare
// instance name) to one of our VMs. It returns "" when there is none.
func (p *Provider) resolve(ctx context.Context, arg string) (host.VM, bool, error) {
	if err := safe.VMName(arg); err != nil {
		return host.VM{}, false, gerrors.NewBadRequestError("invalid instance id: %s", err)
	}
	vms, err := p.host.List(ctx)
	if err != nil {
		return host.VM{}, false, err
	}
	var match *host.VM
	for i, v := range vms {
		if !p.mine(v.Name) {
			continue
		}
		if v.Name == arg {
			return v, true, nil
		}
		if strings.HasSuffix(v.Name, "-"+arg) && match == nil {
			match = &vms[i]
		}
	}
	if match != nil {
		return *match, true, nil
	}
	return host.VM{}, false, nil
}

// bareName maps a VM name back to the name GARM chose (bootstrap Name):
// GARM matches provider instances to its database rows by Name, so a
// prefixed name would never match, and GARM would drop the row without
// calling DeleteInstance, leaking the VM.
func (p *Provider) bareName(vm string) string {
	if p.legacy(vm) && !p.owned(vm) {
		return vm[len(p.cfg.VMPrefix)+9:]
	}
	if !p.owned(vm) {
		return vm
	}
	rest := strings.TrimPrefix(vm, p.scope())
	if i := strings.IndexByte(rest, '-'); i == 8 {
		return rest[i+1:]
	}
	return vm
}

func (p *Provider) instance(ctx context.Context, v host.VM) params.ProviderInstance {
	pi := params.ProviderInstance{
		ProviderID: v.Name,
		Name:       p.bareName(v.Name),
		OSType:     params.Darwin,
		OSArch:     params.Arm64,
		OSName:     "macOS",
		Status:     params.InstanceStopped,
	}
	if v.Running {
		pi.Status = params.InstanceRunning
		if ip, _ := p.host.IP(ctx, v.Name); ip != "" {
			pi.Addresses = []params.Address{{Address: ip, Type: params.PrivateAddress}}
		}
	}
	return pi
}

// CreateInstance clones the base image, boots it and starts the runner.
func (p *Provider) CreateInstance(ctx context.Context, bp params.BootstrapInstance) (params.ProviderInstance, error) {
	if bp.OSType != params.Darwin {
		return params.ProviderInstance{}, gerrors.NewBadRequestError("unsupported os type %q: only darwin", bp.OSType)
	}
	if bp.OSArch != "" && bp.OSArch != params.Arm64 {
		return params.ProviderInstance{}, gerrors.NewBadRequestError("unsupported architecture %q: only arm64", bp.OSArch)
	}
	vm, err := p.vmName(bp.PoolID, bp.Name)
	if err != nil {
		return params.ProviderInstance{}, gerrors.NewBadRequestError("%s", err)
	}
	spec, err := ParseSpec(bp.ExtraSpecs, p.cfg)
	if err != nil {
		return params.ProviderInstance{}, gerrors.NewBadRequestError("%s", err)
	}
	image := bp.Image
	if image == "" {
		image = p.cfg.BaseImage
	}
	if !p.cfg.ImageAllowed(image) {
		return params.ProviderInstance{}, gerrors.NewBadRequestError("image %q is neither base_image nor in allowed_images", image)
	}
	// Validate and render before spending a VM.
	script, err := RenderBootstrap(bp, p.cfg.GuestUser)
	if err != nil {
		return params.ProviderInstance{}, gerrors.NewBadRequestError("%s", err)
	}

	attempted, err := p.cloneUnderCap(ctx, image, vm, spec)
	ok := false
	if attempted {
		// Armed as soon as a clone was ATTEMPTED, success or not: a remote
		// `tart clone` can finish after the local ssh was killed, and a
		// half-built VM would hold a licence slot. Survives a cancelled ctx.
		defer func() {
			if !ok {
				cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx),
					p.cfg.CommandTimeout.Duration*config.BudgetCommandsPerReap)
				defer cancel()
				_ = p.host.Delete(cctx, vm)
			}
		}()
	}
	if err != nil {
		return params.ProviderInstance{}, err
	}

	ip, err := p.host.WaitIP(ctx, vm)
	if err != nil {
		return params.ProviderInstance{}, p.withLog(ctx, vm, fmt.Errorf("instance %s: %w", vm, err))
	}
	if err := p.host.WaitAgent(ctx, vm); err != nil {
		return params.ProviderInstance{}, p.withLog(ctx, vm, fmt.Errorf("instance %s: %w", vm, err))
	}
	if err := p.host.RunScript(ctx, vm, script); err != nil {
		return params.ProviderInstance{}, fmt.Errorf("instance %s: runner bootstrap: %w", vm, err)
	}
	ok = true
	return params.ProviderInstance{
		ProviderID: vm,
		Name:       bp.Name,
		OSType:     params.Darwin,
		OSArch:     params.Arm64,
		OSName:     "macOS",
		Status:     params.InstanceRunning,
		Addresses:  []params.Address{{Address: ip, Type: params.PrivateAddress}},
	}, nil
}

// withLog appends the tail of the VM's `tart run` log to err: the only
// symptom of a VM that never booted is otherwise "no IP".
func (p *Provider) withLog(ctx context.Context, vm string, err error) error {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.cfg.CommandTimeout.Duration)
	defer cancel()
	if tail := p.host.LogTail(cctx, vm); tail != "" {
		return fmt.Errorf("%w; tart run log: %s", err, tail)
	}
	return err
}

// cloneUnderCap enforces the Apple licence limit and starts the VM. The
// count, the duplicate check, the reaping of stale VMs, the clone and the
// start are serialised across provider processes by one flock, so any owned
// VM that is NOT running while we hold the lock is stale: it was left by a
// create that was SIGKILLed (GARM exec_timeout), by a GARM restart, or by a
// failed delete. It is reaped here, otherwise it would hold a licence slot
// for ever (GARM never deletes a provider VM absent from its database).
//
// attempted reports that a clone was started (even if it failed): the caller
// must then delete the VM on any later failure.
func (p *Provider) cloneUnderCap(ctx context.Context, image, vm string, spec Spec) (attempted bool, err error) {
	l, err := lock.Acquire(ctx, p.cfg.LockFile, p.cfg.LockTimeout.Duration, p.cfg.PollInterval.Duration)
	if err != nil {
		return false, fmt.Errorf("waiting for the provider lock: %w", err)
	}
	defer l.Release()

	vms, err := p.host.List(ctx)
	if err != nil {
		return false, err
	}
	for _, v := range vms {
		if v.Name == vm {
			return false, fmt.Errorf("instance %s already exists: %w", vm, gerrors.ErrDuplicateEntity)
		}
	}
	used := 0
	for _, v := range vms {
		if p.mine(v.Name) && !v.Running {
			if err := p.host.Delete(ctx, v.Name); err == nil {
				continue
			}
			// Could not reap it: it still holds a slot.
		}
		// Ours always count; any foreign running VM counts too: the licence
		// is per Mac.
		if p.mine(v.Name) || v.Running {
			used++
		}
	}
	if used >= p.cfg.MaxVMs {
		return false, gerrors.NewNoCapacityError(
			"refusing to create %s: %d macOS VM(s) already on this Mac and the licence allows at most %d concurrent",
			vm, used, p.cfg.MaxVMs)
	}
	if err := p.host.Clone(ctx, image, vm); err != nil {
		return true, err
	}
	if err := p.host.Resources(ctx, vm, spec.CPU, spec.MemoryMB, spec.DiskGB); err != nil {
		return true, err
	}
	if err := p.host.StartDetached(ctx, vm); err != nil {
		return true, err
	}
	// `launchctl submit` returns before `tart run` holds the VM. The lock is
	// kept until the VM is SEEN running: released earlier, a parallel create
	// would find it "not running", take it for stale, and delete it.
	if err := p.host.WaitRunning(ctx, vm); err != nil {
		return true, p.withLog(ctx, vm, fmt.Errorf("instance %s: %w", vm, err))
	}
	return true, nil
}

// DeleteInstance is idempotent: an unknown instance is success.
func (p *Provider) DeleteInstance(ctx context.Context, instance string) error {
	v, found, err := p.resolve(ctx, instance)
	if err != nil || !found {
		return err
	}
	return p.host.Delete(ctx, v.Name)
}

// GetInstance returns one instance or a NotFound error.
func (p *Provider) GetInstance(ctx context.Context, instance string) (params.ProviderInstance, error) {
	v, found, err := p.resolve(ctx, instance)
	if err != nil {
		return params.ProviderInstance{}, err
	}
	if !found {
		return params.ProviderInstance{}, gerrors.NewNotFoundError("instance %s not found", instance)
	}
	return p.instance(ctx, v), nil
}

// ListInstances lists our VMs of one pool.
func (p *Provider) ListInstances(ctx context.Context, poolID string) ([]params.ProviderInstance, error) {
	if err := safe.PoolID(poolID); err != nil {
		return nil, gerrors.NewBadRequestError("%s", err)
	}
	vms, err := p.host.List(ctx)
	if err != nil {
		return nil, err
	}
	prefix := p.scope() + poolID[:8] + "-"
	legacyPrefix := p.cfg.VMPrefix + poolID[:8] + "-"
	out := []params.ProviderInstance{}
	for _, v := range vms {
		if strings.HasPrefix(v.Name, prefix) ||
			(strings.HasPrefix(v.Name, legacyPrefix) && p.legacy(v.Name)) {
			out = append(out, p.instance(ctx, v))
		}
	}
	return out, nil
}

// RemoveAllInstances deletes every VM of this controller (and only those).
func (p *Provider) RemoveAllInstances(ctx context.Context) error {
	vms, err := p.host.List(ctx)
	if err != nil {
		return err
	}
	var first error
	for _, v := range vms {
		if !p.mine(v.Name) {
			continue
		}
		if err := p.host.Delete(ctx, v.Name); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Stop shuts the VM down. force is accepted; tart stop is already a
// bounded shutdown.
func (p *Provider) Stop(ctx context.Context, instance string, _ bool) error {
	v, found, err := p.resolve(ctx, instance)
	if err != nil {
		return err
	}
	if !found {
		return gerrors.NewNotFoundError("instance %s not found", instance)
	}
	if !v.Running {
		return nil // already stopped: `tart stop` would fail
	}
	return p.host.Stop(ctx, v.Name)
}

// Start boots a stopped VM. The runner is ephemeral and is not restarted.
func (p *Provider) Start(ctx context.Context, instance string) error {
	v, found, err := p.resolve(ctx, instance)
	if err != nil {
		return err
	}
	if !found {
		return gerrors.NewNotFoundError("instance %s not found", instance)
	}
	if v.Running {
		// StartDetached removes a leftover job of the same label, which would
		// kill the running VM.
		return nil
	}
	// Same serialisation as create: until the VM is SEEN running, a parallel
	// create's reaper would take it for stale and delete it.
	l, err := lock.Acquire(ctx, p.cfg.LockFile, p.cfg.LockTimeout.Duration, p.cfg.PollInterval.Duration)
	if err != nil {
		return fmt.Errorf("waiting for the provider lock: %w", err)
	}
	defer l.Release()
	if err := p.host.StartDetached(ctx, v.Name); err != nil {
		return err
	}
	if err := p.host.WaitRunning(ctx, v.Name); err != nil {
		return p.withLog(ctx, v.Name, fmt.Errorf("instance %s: %w", v.Name, err))
	}
	return nil
}

// GetVersion returns the provider version.
func (p *Provider) GetVersion(context.Context) string { return Version }

// GetSupportedInterfaceVersions lists the GARM interface versions we speak.
func (p *Provider) GetSupportedInterfaceVersions(context.Context) []string {
	return []string{"v0.1.0", "v0.1.1"}
}

// ValidatePoolInfo checks a pool's image and extra specs.
func (p *Provider) ValidatePoolInfo(_ context.Context, image, _ string, _ string, extraspecs string) error {
	if image != "" && !p.cfg.ImageAllowed(image) {
		return fmt.Errorf("image %q is neither base_image nor in allowed_images", image)
	}
	_, err := ParseSpec([]byte(extraspecs), p.cfg)
	return err
}

// GetConfigJSONSchema returns the JSON schema of the provider TOML config.
func (p *Provider) GetConfigJSONSchema(context.Context) (string, error) { return configSchema, nil }

// GetExtraSpecsJSONSchema returns the JSON schema of the pool extra specs.
func (p *Provider) GetExtraSpecsJSONSchema(context.Context) (string, error) {
	return extraSpecsSchema, nil
}
