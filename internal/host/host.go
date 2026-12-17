package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/cloud-pool-managers/garm-provider-tart/internal/config"
	"github.com/cloud-pool-managers/garm-provider-tart/internal/safe"
)

// ErrNoIP means the VM did not report an IP address before the deadline.
var ErrNoIP = errors.New("VM did not obtain an IP address before the deadline")

// VM is one Tart VM as reported by `tart list`.
type VM struct {
	Name    string
	Running bool
}

// Host is a Tart installation reached over SSH.
type Host struct {
	cfg   *config.Config
	run   Runner
	sleep func(context.Context, time.Duration) error
}

// New returns a Host. Pass OSRunner{} in production.
func New(cfg *config.Config, r Runner) *Host {
	return &Host{cfg: cfg, run: r, sleep: sleepCtx}
}

// SetSleep replaces the poll sleeper (tests).
func (h *Host) SetSleep(f func(context.Context, time.Duration) error) { h.sleep = f }

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// sshArgs builds the ssh argv. The host key is pinned: StrictHostKeyChecking
// is "yes" (never accept-new), the user's ssh config and the system known
// hosts are ignored, and only the dedicated key is offered.
func (h *Host) sshArgs(remote string) []string {
	c := h.cfg
	a := []string{
		"-F", "/dev/null",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + c.KnownHostsFile,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "VerifyHostKeyDNS=no",
		"-o", "CheckHostIP=no",
		"-o", "IdentitiesOnly=yes",
		"-o", "IdentityFile=" + c.KeyFile,
		"-o", "IdentityAgent=none",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "RequestTTY=no",
		"-o", "ConnectTimeout=" + strconv.Itoa(connectSeconds(c.CommandTimeout.Duration)),
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=4",
		"-p", strconv.Itoa(c.Port),
	}
	if c.ProxyJump != "" {
		a = append(a, "-J", c.ProxyJump)
	}
	return append(a, "--", c.User+"@"+c.Host, remote)
}

func connectSeconds(d time.Duration) int {
	s := int(d / time.Second)
	if s > 30 {
		s = 30
	}
	if s < 1 {
		s = 1
	}
	return s
}

// remote runs one tart sub-command. Every word must be a shell-safe token
// (the remote side parses the line with the user's login shell); raw
// shell syntax is never accepted from callers.
func (h *Host) remote(ctx context.Context, timeout time.Duration, stdin []byte, suffix string, words ...string) (Result, error) {
	return h.remoteBin(ctx, timeout, stdin, suffix, h.cfg.TartPath, words...)
}

// remoteBin is remote for any absolute binary path (launchctl, mkdir...).
func (h *Host) remoteBin(ctx context.Context, timeout time.Duration, stdin []byte, suffix, bin string, words ...string) (Result, error) {
	line := make([]string, 0, len(words)+1)
	line = append(line, bin)
	line = append(line, words...)
	for _, w := range line {
		if err := safe.ShellWord(w); err != nil {
			return Result{}, fmt.Errorf("refusing remote command: %w", err)
		}
	}
	cmd := strings.Join(line, " ") + suffix
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := h.run.Run(ctx, h.cfg.SSHPath, h.sshArgs(cmd), stdin)
	if err != nil {
		return res, fmt.Errorf("tart %s: %w", words[0], redact(err))
	}
	return res, nil
}

func redact(err error) error {
	var ee *ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 2048 {
		return &ExitError{Code: ee.Code, Stderr: ee.Stderr[:2048] + "..."}
	}
	return err
}

// List returns the local VMs.
func (h *Host) List(ctx context.Context) ([]VM, error) {
	res, err := h.remote(ctx, h.cfg.CommandTimeout.Duration, nil, "", "list", "--source", "local", "--format", "json")
	if err != nil {
		return nil, err
	}
	var raw []struct {
		Name    string `json:"Name"`
		Running *bool  `json:"Running"`
		State   string `json:"State"`
	}
	if err := json.Unmarshal(res.Stdout, &raw); err != nil {
		return nil, fmt.Errorf("tart list: unparsable output: %w", err)
	}
	vms := make([]VM, 0, len(raw))
	for _, r := range raw {
		running := strings.EqualFold(r.State, "running")
		if r.Running != nil {
			running = running || *r.Running
		}
		vms = append(vms, VM{Name: r.Name, Running: running})
	}
	return vms, nil
}

// Clone clones image into a new local VM.
func (h *Host) Clone(ctx context.Context, image, name string) error {
	if err := safe.Image(image); err != nil {
		return err
	}
	if err := safe.VMName(name); err != nil {
		return err
	}
	_, err := h.remote(ctx, h.cfg.CloneTimeout.Duration, nil, "", "clone", image, name)
	return err
}

// Resources sets CPU/memory/disk; zero values are left untouched.
func (h *Host) Resources(ctx context.Context, name string, cpu, memMB, diskGB int) error {
	if err := safe.VMName(name); err != nil {
		return err
	}
	w := []string{"set", name}
	if cpu > 0 {
		w = append(w, "--cpu", strconv.Itoa(cpu))
	}
	if memMB > 0 {
		w = append(w, "--memory", strconv.Itoa(memMB))
	}
	if diskGB > 0 {
		w = append(w, "--disk-size", strconv.Itoa(diskGB))
	}
	if len(w) == 2 {
		return nil
	}
	_, err := h.remote(ctx, h.cfg.CommandTimeout.Duration, nil, "", w...)
	return err
}

// Fixed macOS system paths of the helpers used next to tart.
const (
	binLaunchctl = "/bin/launchctl"
	binMkdir     = "/bin/mkdir"
	binTail      = "/usr/bin/tail"
	binRm        = "/bin/rm"
)

// Label is the launchd job label of one VM's `tart run`.
func Label(name string) string { return "garm.tart." + name }

// LogFile is the per-VM log of `tart run` (stdout and stderr).
func (h *Host) LogFile(name string) string {
	return strings.TrimRight(h.cfg.LogDir, "/") + "/" + name + ".log"
}

// StartDetached boots the VM headless under launchd, so that it survives the
// end of the ssh session (a background job of a non-interactive session does
// not reliably do so). The job is `launchctl submit`ted into the user's
// launchd domain, with stdout/stderr in a per-VM log; Delete removes both.
func (h *Host) StartDetached(ctx context.Context, name string) error {
	if err := safe.VMName(name); err != nil {
		return err
	}
	to := h.cfg.CommandTimeout.Duration
	if _, err := h.remoteBin(ctx, to, nil, "", binMkdir, "-p", h.cfg.LogDir); err != nil {
		return err
	}
	// A leftover job with the same label (a failed earlier start) would make
	// submit fail; removing an absent label is not an error worth reporting.
	_, _ = h.remoteBin(ctx, to, nil, "", binLaunchctl, "remove", Label(name))
	log := h.LogFile(name)
	_, err := h.remoteBin(ctx, to, nil, "", binLaunchctl, "submit",
		"-l", Label(name), "-o", log, "-e", log, "--", h.cfg.TartPath, "run", "--no-graphics", name)
	if err != nil {
		return fmt.Errorf("launchctl submit: %w", redact(err))
	}
	return nil
}

// LogTail returns the last lines of the VM's run log, for error messages.
func (h *Host) LogTail(ctx context.Context, name string) string {
	if safe.VMName(name) != nil {
		return ""
	}
	res, err := h.remoteBin(ctx, h.cfg.CommandTimeout.Duration, nil, "", binTail, "-n", "20", h.LogFile(name))
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(res.Stdout))
	if len(s) > 2048 {
		s = s[len(s)-2048:]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' {
			return ' '
		}
		return r
	}, s)
}

// WaitIP polls `tart ip` until the VM has an address or IPTimeout passes.
func (h *Host) WaitIP(ctx context.Context, name string) (string, error) {
	if err := safe.VMName(name); err != nil {
		return "", err
	}
	deadline := time.Now().Add(h.cfg.IPTimeout.Duration)
	for {
		res, err := h.remote(ctx, h.cfg.CommandTimeout.Duration, nil, "", "ip", "--wait", "5", name)
		if err == nil {
			ip := strings.TrimSpace(string(res.Stdout))
			if safe.Host(ip) == nil {
				return ip, nil
			}
		} else if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if !time.Now().Add(h.cfg.PollInterval.Duration).Before(deadline) {
			return "", fmt.Errorf("%w (%s)", ErrNoIP, h.cfg.IPTimeout.Duration)
		}
		if err := h.sleep(ctx, h.cfg.PollInterval.Duration); err != nil {
			return "", err
		}
	}
}

// IP returns the current address of a running VM, or "" if it has none.
func (h *Host) IP(ctx context.Context, name string) (string, error) {
	if err := safe.VMName(name); err != nil {
		return "", err
	}
	res, err := h.remote(ctx, h.cfg.CommandTimeout.Duration, nil, "", "ip", name)
	if err != nil {
		return "", nil //nolint:nilerr // no address is a normal state
	}
	ip := strings.TrimSpace(string(res.Stdout))
	if safe.Host(ip) != nil {
		return "", nil
	}
	return ip, nil
}

// WaitAgent polls `tart exec` until the guest agent answers.
func (h *Host) WaitAgent(ctx context.Context, name string) error {
	if err := safe.VMName(name); err != nil {
		return err
	}
	deadline := time.Now().Add(h.cfg.AgentTimeout.Duration)
	var last error
	for {
		_, err := h.remote(ctx, h.cfg.CommandTimeout.Duration, nil, "", "exec", name, "/usr/bin/true")
		if err == nil {
			return nil
		}
		last = err
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !time.Now().Add(h.cfg.PollInterval.Duration).Before(deadline) {
			return fmt.Errorf("guest agent not ready after %s: %w", h.cfg.AgentTimeout.Duration, last)
		}
		if err := h.sleep(ctx, h.cfg.PollInterval.Duration); err != nil {
			return err
		}
	}
}

// RunScript feeds script to a bash running inside the guest. The script
// travels on stdin only: never argv, never an environment variable, never a
// file on the Mac's disk.
func (h *Host) RunScript(ctx context.Context, name string, script []byte) error {
	if err := safe.VMName(name); err != nil {
		return err
	}
	_, err := h.remote(ctx, h.cfg.BootstrapTimeout.Duration, script, "", "exec", "-i", name, "/bin/bash", "-s")
	return err
}

// Stop shuts a VM down.
func (h *Host) Stop(ctx context.Context, name string) error {
	if err := safe.VMName(name); err != nil {
		return err
	}
	_, err := h.remote(ctx, h.cfg.CommandTimeout.Duration, nil, "", "stop", name)
	return err
}

// Delete stops (best effort), removes the launchd job and the run log, and
// deletes the VM. A failed stop is not fatal (the VM may already be stopped);
// if the VM is really stuck, `tart delete` reports it.
func (h *Host) Delete(ctx context.Context, name string) error {
	if err := safe.VMName(name); err != nil {
		return err
	}
	to := h.cfg.CommandTimeout.Duration
	_, _ = h.remote(ctx, to, nil, "", "stop", name)
	_, _ = h.remoteBin(ctx, to, nil, "", binLaunchctl, "remove", Label(name))
	_, err := h.remote(ctx, to, nil, "", "delete", name)
	if err != nil {
		return err
	}
	// The VM is gone: the log has no further use. Best effort.
	_, _ = h.remoteBin(ctx, to, nil, "", binRm, "-f", h.LogFile(name))
	return nil
}
