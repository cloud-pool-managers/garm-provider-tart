package provider

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/cloud-pool-managers/garm-provider-tart/internal/config"
)

// maxSpecBytes bounds the pool extra specs before they are parsed.
const maxSpecBytes = 16 << 10

// Spec is the per-pool extra specs document. Unknown keys are refused, so a
// typo (or a GARM-level template override we do not honour) is an error and
// not a silent no-op.
type Spec struct {
	CPU      int `json:"cpu,omitempty"`
	MemoryMB int `json:"memory_mb,omitempty"`
	DiskGB   int `json:"disk_gb,omitempty"`
}

// ParseSpec strictly parses and bounds the extra specs against cfg, and
// fills the configured defaults.
func ParseSpec(raw []byte, cfg *config.Config) (Spec, error) {
	var s Spec
	if len(raw) > maxSpecBytes {
		return s, fmt.Errorf("extra specs: larger than %d bytes", maxSpecBytes)
	}
	if len(bytes.TrimSpace(raw)) > 0 && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&s); err != nil {
			return Spec{}, fmt.Errorf("extra specs: %w", err)
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return Spec{}, errors.New("extra specs: trailing data")
		}
	}
	if s.CPU == 0 {
		s.CPU = cfg.DefaultCPU
	}
	if s.MemoryMB == 0 {
		s.MemoryMB = cfg.DefaultMemoryMB
	}
	if s.DiskGB == 0 {
		s.DiskGB = cfg.DefaultDiskGB
	}
	if s.CPU < 1 || s.CPU > cfg.MaxCPU {
		return Spec{}, fmt.Errorf("extra specs: cpu must be in 1..%d", cfg.MaxCPU)
	}
	if s.MemoryMB < 1024 || s.MemoryMB > cfg.MaxMemoryMB {
		return Spec{}, fmt.Errorf("extra specs: memory_mb must be in 1024..%d", cfg.MaxMemoryMB)
	}
	if s.DiskGB < 0 || s.DiskGB > cfg.MaxDiskGB {
		return Spec{}, fmt.Errorf("extra specs: disk_gb must be in 0..%d", cfg.MaxDiskGB)
	}
	return s, nil
}

const extraSpecsSchema = `{
  "$schema": "http://cloudbase.it/garm-provider-tart/schemas/extra_specs#",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "cpu": {"type": "integer", "minimum": 1, "description": "vCPUs given to the VM (default: provider default_cpu)."},
    "memory_mb": {"type": "integer", "minimum": 1024, "description": "Memory in MiB (default: provider default_memory_mb)."},
    "disk_gb": {"type": "integer", "minimum": 0, "description": "Disk size in GB; grow only, 0 keeps the image size."}
  }
}`

const configSchema = `{
  "$schema": "http://cloudbase.it/garm-provider-tart/schemas/config#",
  "type": "object",
  "additionalProperties": false,
  "required": ["host", "user", "key_file", "known_hosts_file", "base_image"],
  "properties": {
    "host": {"type": "string"},
    "port": {"type": "integer", "default": 22},
    "user": {"type": "string"},
    "key_file": {"type": "string"},
    "known_hosts_file": {"type": "string"},
    "proxy_jump": {"type": "string"},
    "ssh_path": {"type": "string", "default": "ssh"},
    "tart_path": {"type": "string", "default": "/opt/homebrew/bin/tart"},
    "base_image": {"type": "string"},
    "allowed_images": {"type": "array", "items": {"type": "string"}},
    "vm_prefix": {"type": "string", "default": "garm-"},
    "max_vms": {"type": "integer", "minimum": 1, "maximum": 2, "default": 2},
    "lock_file": {"type": "string"},
    "guest_user": {"type": "string", "default": "admin"},
    "max_cpu": {"type": "integer", "default": 8},
    "max_memory_mb": {"type": "integer", "default": 16384},
    "max_disk_gb": {"type": "integer", "default": 200},
    "default_cpu": {"type": "integer", "default": 4},
    "default_memory_mb": {"type": "integer", "default": 16384},
    "default_disk_gb": {"type": "integer", "default": 0},
    "command_timeout": {"type": "string", "default": "60s"},
    "clone_timeout": {"type": "string", "default": "10m"},
    "ip_timeout": {"type": "string", "default": "5m"},
    "agent_timeout": {"type": "string", "default": "5m"},
    "bootstrap_timeout": {"type": "string", "default": "10m"},
    "lock_timeout": {"type": "string", "default": "3m"},
    "poll_interval": {"type": "string", "default": "2s"}
  }
}`
