// Package config loads and validates the provider TOML configuration.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/cloud-pool-managers/garm-provider-tart/internal/safe"
)

// MaxLicensedVMs is the number of concurrent macOS VMs Apple's licence
// allows on one Mac. MaxVMs can lower it, never raise it.
const MaxLicensedVMs = 2

// maxConfigSize bounds the file read; a provider config is a few hundred bytes.
const maxConfigSize = 1 << 20

// Duration is a time.Duration written as a TOML string ("90s", "10m").
type Duration struct{ time.Duration }

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	if v <= 0 || v > 24*time.Hour {
		return fmt.Errorf("duration %s out of range (0, 24h]", v)
	}
	d.Duration = v
	return nil
}

// Config is the provider configuration (GARM_PROVIDER_CONFIG_FILE).
type Config struct {
	// Transport to the dedicated Mac.
	Host           string `toml:"host"`
	Port           int    `toml:"port"`
	User           string `toml:"user"`
	KeyFile        string `toml:"key_file"`
	KnownHostsFile string `toml:"known_hosts_file"`
	ProxyJump      string `toml:"proxy_jump"`
	SSHPath        string `toml:"ssh_path"`

	// Tart on the Mac.
	TartPath string `toml:"tart_path"`

	// Images and VMs.
	BaseImage     string   `toml:"base_image"`
	AllowedImages []string `toml:"allowed_images"`
	VMPrefix      string   `toml:"vm_prefix"`
	MaxVMs        int      `toml:"max_vms"`
	LockFile      string   `toml:"lock_file"`
	GuestUser     string   `toml:"guest_user"`
	// LogDir is an absolute path ON THE MAC holding one `tart run` log per VM.
	LogDir string `toml:"log_dir"`

	// Resource bounds for the cpu/memory_mb/disk_gb extra specs.
	MaxCPU      int `toml:"max_cpu"`
	MaxMemoryMB int `toml:"max_memory_mb"`
	MaxDiskGB   int `toml:"max_disk_gb"`

	// Sizes applied when the pool extra specs omit them (0 for disk = keep
	// the image's own size). Defaults suit 2 VMs on a 10-core/64 GiB Mac.
	DefaultCPU      int `toml:"default_cpu"`
	DefaultMemoryMB int `toml:"default_memory_mb"`
	DefaultDiskGB   int `toml:"default_disk_gb"`

	// Every wait is configurable; none is hard-coded.
	CommandTimeout   Duration `toml:"command_timeout"`
	CloneTimeout     Duration `toml:"clone_timeout"`
	IPTimeout        Duration `toml:"ip_timeout"`
	AgentTimeout     Duration `toml:"agent_timeout"`
	BootstrapTimeout Duration `toml:"bootstrap_timeout"`
	LockTimeout      Duration `toml:"lock_timeout"`
	PollInterval     Duration `toml:"poll_interval"`
}

// Load reads, defaults and validates the file at path.
func Load(path string) (*Config, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxConfigSize {
		return nil, errors.New("config: not a regular file or larger than 1 MiB")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return Parse(raw, filepath.Dir(path))
}

// Parse decodes TOML, rejecting unknown keys, applies defaults and validates.
// dir is where the default lock file lives.
func Parse(raw []byte, dir string) (*Config, error) {
	if len(raw) > maxConfigSize {
		return nil, errors.New("config: larger than 1 MiB")
	}
	var c Config
	md, err := toml.Decode(string(raw), &c)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if u := md.Undecoded(); len(u) > 0 {
		return nil, fmt.Errorf("config: unknown key %q", u[0].String())
	}
	c.defaults(dir)
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) defaults(dir string) {
	setS := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
	}
	setI := func(p *int, v int) {
		if *p == 0 {
			*p = v
		}
	}
	setD := func(p *Duration, v time.Duration) {
		if p.Duration == 0 {
			p.Duration = v
		}
	}
	setI(&c.Port, 22)
	setS(&c.SSHPath, "ssh")
	setS(&c.TartPath, "/opt/homebrew/bin/tart")
	setS(&c.VMPrefix, "garm-")
	setI(&c.MaxVMs, MaxLicensedVMs)
	setS(&c.GuestUser, "admin")
	setS(&c.LockFile, filepath.Join(dir, "garm-provider-tart.lock"))
	setI(&c.MaxCPU, 8)
	setI(&c.MaxMemoryMB, 16384)
	setI(&c.MaxDiskGB, 200)
	setI(&c.DefaultCPU, 4)
	setI(&c.DefaultMemoryMB, 16384)
	setD(&c.CommandTimeout, 60*time.Second)
	setD(&c.CloneTimeout, 10*time.Minute)
	setD(&c.IPTimeout, 5*time.Minute)
	setD(&c.AgentTimeout, 5*time.Minute)
	setD(&c.BootstrapTimeout, 10*time.Minute)
	setD(&c.LockTimeout, 3*time.Minute)
	if c.LogDir == "" && c.User != "" {
		c.LogDir = "/Users/" + c.User + "/.garm-provider-tart/logs"
	}
	setD(&c.PollInterval, 2*time.Second)
}

// Command counts of the Budget, in units of command_timeout.
const (
	// BudgetCommandsPerReap is one reaped stale VM: stop, job removal (remove
	// and its verifying list, twice when the job survives the first remove),
	// a second stop, delete, log removal.
	BudgetCommandsPerReap = 8
	// BudgetFixedCommands: list 1, set 1, mkdir 1, leftover-job removal 1,
	// job wrapper install 2 (tee to a temporary name, then mv), submit 1,
	// WaitRunning 2 (its deadline is command_timeout and the last list may
	// start just before it), WaitIP 1, WaitAgent 1 (each poll loop overshoots
	// its deadline by one command), the log tail of the failing wait 1, and the
	// failure cleanup, a Delete under a context of BudgetCommandsPerReap
	// command timeouts.
	BudgetFixedCommands = 4 + 2 + 1 + 2 + 1 + 1 + 1 + BudgetCommandsPerReap
)

// Budget is the worst-case wall time of one CreateInstance: every bounded
// wait plus the short remote commands around them (list, set, mkdir, remove,
// the wrapper write, submit, ip), the reaping of stale VMs under the lock (up to
// max_vms of them, BudgetCommandsPerReap commands each), the wait for the VM to
// be seen running, and the cleanup of a failed create (a Delete under a context
// of BudgetCommandsPerReap command timeouts). GARM's exec_timeout_seconds for this
// provider must exceed it, or GARM SIGKILLs a create half-way.
func (c *Config) Budget() time.Duration {
	commands := BudgetFixedCommands + c.MaxVMs*BudgetCommandsPerReap
	return c.LockTimeout.Duration + c.CloneTimeout.Duration + c.IPTimeout.Duration +
		c.AgentTimeout.Duration + c.BootstrapTimeout.Duration +
		time.Duration(commands)*c.CommandTimeout.Duration
}

// Validate checks every field against its allow-list.
func (c *Config) Validate() error {
	checks := []struct {
		name string
		err  error
	}{
		{"host", safe.Host(c.Host)},
		{"user", safe.User(c.User)},
		{"tart_path", safe.RemotePath(c.TartPath)},
		{"log_dir", safe.RemotePath(c.LogDir)},
		{"base_image", safe.Image(c.BaseImage)},
		{"guest_user", safe.User(c.GuestUser)},
	}
	for _, ch := range checks {
		if ch.err != nil {
			return fmt.Errorf("config: %s: %w", ch.name, ch.err)
		}
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("config: port %d out of range", c.Port)
	}
	if c.ProxyJump != "" {
		if err := safe.ProxyJump(c.ProxyJump); err != nil {
			return fmt.Errorf("config: %w", err)
		}
	}
	for _, p := range []struct{ n, v string }{
		{"key_file", c.KeyFile}, {"known_hosts_file", c.KnownHostsFile}, {"lock_file", c.LockFile},
	} {
		if p.v == "" {
			return fmt.Errorf("config: %s is required", p.n)
		}
		if !filepath.IsAbs(p.v) || strings.ContainsAny(p.v, "\x00\n\r") {
			return fmt.Errorf("config: %s must be an absolute path", p.n)
		}
	}
	if c.SSHPath != "ssh" && !filepath.IsAbs(c.SSHPath) {
		return errors.New("config: ssh_path must be \"ssh\" or an absolute path")
	}
	if len(c.VMPrefix) > 16 {
		return errors.New("config: vm_prefix longer than 16 bytes")
	}
	if err := safe.VMName(c.VMPrefix + "x"); err != nil {
		return fmt.Errorf("config: vm_prefix: %w", err)
	}
	if c.MaxVMs < 1 || c.MaxVMs > MaxLicensedVMs {
		return fmt.Errorf("config: max_vms %d outside 1..%d (Apple licence: at most %d concurrent macOS VMs per Mac)",
			c.MaxVMs, MaxLicensedVMs, MaxLicensedVMs)
	}
	if len(c.AllowedImages) > 64 {
		return errors.New("config: too many allowed_images")
	}
	for _, im := range c.AllowedImages {
		if err := safe.Image(im); err != nil {
			return fmt.Errorf("config: allowed_images: %w", err)
		}
	}
	if c.MaxCPU < 1 || c.MaxCPU > 64 || c.MaxMemoryMB < 1024 || c.MaxMemoryMB > 1<<20 || c.MaxDiskGB < 1 || c.MaxDiskGB > 4096 {
		return errors.New("config: max_cpu/max_memory_mb/max_disk_gb out of range")
	}
	if c.DefaultCPU < 1 || c.DefaultCPU > c.MaxCPU || c.DefaultMemoryMB < 1024 || c.DefaultMemoryMB > c.MaxMemoryMB ||
		c.DefaultDiskGB < 0 || c.DefaultDiskGB > c.MaxDiskGB {
		return errors.New("config: default_cpu/default_memory_mb/default_disk_gb outside the max_* bounds")
	}
	return nil
}

// ImageAllowed reports whether a pool may use image.
func (c *Config) ImageAllowed(image string) bool {
	if image == c.BaseImage {
		return true
	}
	for _, a := range c.AllowedImages {
		if a == image {
			return true
		}
	}
	return false
}
