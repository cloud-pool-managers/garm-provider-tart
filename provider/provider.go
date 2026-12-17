// Package provider implements the GARM external provider interface
// (v0.1.0 and v0.1.1) on top of Tart VMs reached over SSH.
package provider

import (
	"context"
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

// vmName derives the VM name: prefix + first 8 chars of the pool ID + "-" +
// the GARM-chosen instance name. The pool part lets ListInstances filter by
// pool without any state file.
func (p *Provider) vmName(poolID, name string) (string, error) {
	if err := safe.PoolID(poolID); err != nil {
		return "", err
	}
	if err := safe.VMName(name); err != nil {
		return "", err
	}
	vm := p.cfg.VMPrefix + poolID[:8] + "-" + name
	if err := safe.VMName(vm); err != nil {
		return "", fmt.Errorf("derived VM name: %w", err)
	}
	return vm, nil
}

func (p *Provider) owned(name string) bool { return strings.HasPrefix(name, p.cfg.VMPrefix) }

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
		if !p.owned(v.Name) {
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

func (p *Provider) instance(ctx context.Context, v host.VM) params.ProviderInstance {
	pi := params.ProviderInstance{
		ProviderID: v.Name,
		Name:       v.Name,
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

	if err := p.cloneUnderCap(ctx, image, vm, spec); err != nil {
		return params.ProviderInstance{}, err
	}
	ok := false
	defer func() {
		if !ok {
			// Survive a cancelled ctx: a half-built VM would hold a licence slot.
			cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.cfg.CommandTimeout.Duration)
			defer cancel()
			_ = p.host.Delete(cctx, vm)
		}
	}()

	if err := p.host.StartDetached(ctx, vm); err != nil {
		return params.ProviderInstance{}, err
	}
	ip, err := p.host.WaitIP(ctx, vm)
	if err != nil {
		return params.ProviderInstance{}, fmt.Errorf("instance %s: %w", vm, err)
	}
	if err := p.host.WaitAgent(ctx, vm); err != nil {
		return params.ProviderInstance{}, fmt.Errorf("instance %s: %w", vm, err)
	}
	if err := p.host.RunScript(ctx, vm, script); err != nil {
		return params.ProviderInstance{}, fmt.Errorf("instance %s: runner bootstrap: %w", vm, err)
	}
	ok = true
	return params.ProviderInstance{
		ProviderID: vm,
		Name:       vm,
		OSType:     params.Darwin,
		OSArch:     params.Arm64,
		OSName:     "macOS",
		Status:     params.InstanceRunning,
		Addresses:  []params.Address{{Address: ip, Type: params.PrivateAddress}},
	}, nil
}

// cloneUnderCap enforces the Apple licence limit. The count, the duplicate
// check and the clone are serialised across provider processes by a flock;
// once cloned, our VM counts towards the cap on its own (name prefix).
func (p *Provider) cloneUnderCap(ctx context.Context, image, vm string, spec Spec) error {
	l, err := lock.Acquire(ctx, p.cfg.LockFile, p.cfg.LockTimeout.Duration, p.cfg.PollInterval.Duration)
	if err != nil {
		return fmt.Errorf("waiting for the provider lock: %w", err)
	}
	defer l.Release()

	vms, err := p.host.List(ctx)
	if err != nil {
		return err
	}
	used := 0
	for _, v := range vms {
		if v.Name == vm {
			return gerrors.NewConflictError("instance %s already exists", vm)
		}
		// Ours always count (a cloned-but-stopped VM is about to run); any
		// foreign running VM counts too: the licence is per Mac.
		if p.owned(v.Name) || v.Running {
			used++
		}
	}
	if used >= p.cfg.MaxVMs {
		return gerrors.NewNoCapacityError(
			"refusing to create %s: %d macOS VM(s) already on this Mac and the licence allows at most %d concurrent",
			vm, used, p.cfg.MaxVMs)
	}
	if err := p.host.Clone(ctx, image, vm); err != nil {
		return err
	}
	if err := p.host.Resources(ctx, vm, spec.CPU, spec.MemoryMB, spec.DiskGB); err != nil {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.cfg.CommandTimeout.Duration)
		defer cancel()
		_ = p.host.Delete(cctx, vm)
		return err
	}
	return nil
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
	prefix := p.cfg.VMPrefix + poolID[:8] + "-"
	out := []params.ProviderInstance{}
	for _, v := range vms {
		if strings.HasPrefix(v.Name, prefix) {
			out = append(out, p.instance(ctx, v))
		}
	}
	return out, nil
}

// RemoveAllInstances deletes every VM carrying our prefix (and only those).
func (p *Provider) RemoveAllInstances(ctx context.Context) error {
	vms, err := p.host.List(ctx)
	if err != nil {
		return err
	}
	var first error
	for _, v := range vms {
		if !p.owned(v.Name) {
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
	return p.host.StartDetached(ctx, v.Name)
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
