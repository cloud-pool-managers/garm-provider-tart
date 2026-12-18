package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// pct doubles the % of a value ssh reads as an option: ssh_config(5) expands
// %-tokens in UserKnownHostsFile and IdentityFile.
func pct(s string) string { return strings.ReplaceAll(s, "%", "%%") }

// pinned is the option list shared by the target hop and every jump hop. The
// host key is pinned: StrictHostKeyChecking is "yes" (never accept-new), the
// user's ssh config and the system known hosts are ignored, and only the
// dedicated key is offered. pctLevels is how many times a literal % in a path
// is doubled (1 for an argv, 2 inside a ProxyCommand, which ssh expands too).
func (h *Host) pinned(pctLevels int) []string {
	c := h.cfg
	known, key := c.KnownHostsFile, c.KeyFile
	for i := 0; i < pctLevels; i++ {
		known, key = pct(known), pct(key)
	}
	return []string{
		"-F", "/dev/null",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + known,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "VerifyHostKeyDNS=no",
		"-o", "CheckHostIP=no",
		"-o", "IdentitiesOnly=yes",
		"-o", "IdentityFile=" + key,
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
	}
}

// shq quotes one word for the local shell that runs a ProxyCommand.
func shq(w string) string {
	if w != "" && strings.Trim(w, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./:=@%+,-") == "" {
		return w
	}
	return "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
}

// jumpCommand is the ProxyCommand that reaches the target through hops, every
// hop carrying the same pinning as the target. `ssh -J` applies the
// command-line -o options to the destination only (ssh_config(5), ProxyJump),
// so the hop would otherwise fall back to the defaults, with no pinned host
// key. A hop is reached through the previous ones, by a nested ProxyCommand
// whose % are doubled once more (ssh expands the outer string first).
func (h *Host) jumpCommand(hops []string) string {
	words := []string{h.cfg.SSHPath}
	words = append(words, h.pinned(2)...)
	if n := len(hops); n > 1 {
		inner := h.jumpCommand(hops[:n-1])
		words = append(words, "-o", "ProxyCommand="+pct(inner))
	}
	words = append(words, "-W", "%h:%p", "ssh://"+hops[len(hops)-1])
	for i, w := range words {
		words[i] = shq(w)
	}
	return strings.Join(words, " ")
}

// sshArgs builds the ssh argv (see pinned).
func (h *Host) sshArgs(remote string) []string {
	c := h.cfg
	a := h.pinned(1)
	a = append(a, "-p", strconv.Itoa(c.Port))
	if c.ProxyJump != "" {
		a = append(a, "-o", "ProxyCommand="+h.jumpCommand(strings.Split(c.ProxyJump, ",")))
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
	binTee       = "/usr/bin/tee"
	binMv        = "/bin/mv"
	binSh        = "/bin/sh"
)

// WrapperScript is what every VM's launchd job runs: $1 label, $2 launchctl,
// $3 tart, $4 VM name. It runs the VM in the foreground, then removes the
// job's own label so that launchd does not relaunch a VM that was shut down
// (or crashed), and returns tart's exit status. Fixed text: no bootstrap
// field is ever interpolated into it.
const WrapperScript = `#!/bin/sh
"$3" run --no-graphics "$4"
rc=$?
"$2" remove "$1"
exit $rc
`

// WrapperFile is where the job wrapper is stored on the Mac: its name carries
// the first 8 hex digits of the SHA-256 of WrapperScript, so a changed script
// is a new file and a file a running job executes is never rewritten.
func (h *Host) WrapperFile() string {
	sum := sha256.Sum256([]byte(WrapperScript))
	return strings.TrimRight(h.cfg.LogDir, "/") + "/wrapper-" + hex.EncodeToString(sum[:4]) + ".sh"
}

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
	// The job runs a tiny wrapper that removes its own label once `tart run`
	// has exited. A `launchctl submit` job is otherwise relaunched whenever it
	// ends after 10 s or more (launchd's unconditional KeepAlive), so a VM
	// shut down cleanly with `tart stop` would boot again. The wrapper is
	// written with tee (stdin) to a per-VM temporary name, then renamed into
	// its content-addressed place (atomic), so no shell syntax crosses ssh and
	// a running job never sees a half-written or rewritten script.
	script := h.WrapperFile()
	tmp := script + "." + name + ".tmp"
	if _, err := h.remoteBin(ctx, to, []byte(WrapperScript), "", binTee, tmp); err != nil {
		return fmt.Errorf("writing the job wrapper: %w", redact(err))
	}
	if _, err := h.remoteBin(ctx, to, nil, "", binMv, tmp, script); err != nil {
		return fmt.Errorf("installing the job wrapper: %w", redact(err))
	}
	log := h.LogFile(name)
	_, err := h.remoteBin(ctx, to, nil, "", binLaunchctl, "submit",
		"-l", Label(name), "-o", log, "-e", log, "--", binSh, script, Label(name), binLaunchctl, h.cfg.TartPath, name)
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

// WaitRunning polls `tart list` until the VM is reported running or
// CommandTimeout passes: `launchctl submit` returns before `tart run` holds
// the VM, and until then the VM looks stopped (and stale) to anyone listing.
func (h *Host) WaitRunning(ctx context.Context, name string) error {
	if err := safe.VMName(name); err != nil {
		return err
	}
	deadline := time.Now().Add(h.cfg.CommandTimeout.Duration)
	for {
		vms, err := h.List(ctx)
		if err != nil {
			return err
		}
		for _, v := range vms {
			if v.Name == name && v.Running {
				return nil
			}
		}
		if !time.Now().Add(h.cfg.PollInterval.Duration).Before(deadline) {
			return fmt.Errorf("VM %s is not running %s after launchctl submit", name, h.cfg.CommandTimeout.Duration)
		}
		if err := h.sleep(ctx, h.cfg.PollInterval.Duration); err != nil {
			return err
		}
	}
}

// removeJob removes the VM's launchd job and VERIFIES it is gone: a job that
// survives keeps relaunching `tart run` for a VM that is being deleted.
//
// Order: callers stop the VM FIRST. `launchctl remove` makes launchd terminate
// the job's process with SIGTERM (launchctl(1), "remove"), and `tart run` only
// handles SIGINT for a clean shutdown (Tart's Run.swift installs the SIGINT
// handler; the PR #3 reviewers cite Run.swift:679), so removing the job first
// killed the VM abruptly and the following `tart stop` failed with "not
// running".
//
// A bare `launchctl submit` job is relaunched even after a clean exit once it
// has run 10 s (measured by the PR #4 reviewer), which would boot the stopped
// VM again and have this removal kill it hard. StartDetached therefore runs
// `tart run` through WrapperScript, which removes the job's own label as soon
// as `tart run` returns: after a graceful `tart stop` the job is already gone
// and this function only verifies that. If the stop failed or the wrapper
// could not remove the label, the removal below (SIGTERM) is the fallback.
//
// A remove is checked with `launchctl list <label>`: a command failure there
// means the label is absent (success); a successful list means the job
// survived, and it is removed once more before giving up.
func (h *Host) removeJob(ctx context.Context, name string) error {
	to := h.cfg.CommandTimeout.Duration
	for attempt := 0; attempt < 2; attempt++ {
		_, rmErr := h.remoteBin(ctx, to, nil, "", binLaunchctl, "remove", Label(name))
		_, lsErr := h.remoteBin(ctx, to, nil, "", binLaunchctl, "list", Label(name))
		if lsErr != nil {
			var ee *ExitError
			if errors.As(lsErr, &ee) && ee.Code != 255 {
				return nil // launchctl ran and does not know the label: gone
			}
			return fmt.Errorf("launchctl list %s: %w", Label(name), redact(lsErr))
		}
		if attempt == 1 {
			return fmt.Errorf("launchd job %s survived launchctl remove (remove: %v)", Label(name), rmErr)
		}
	}
	return nil
}

// stopVM runs `tart stop`; a VM that is not running is not an error (the job
// removal or the guest may have ended it already).
func (h *Host) stopVM(ctx context.Context, name string) error {
	_, err := h.remote(ctx, h.cfg.CommandTimeout.Duration, nil, "", "stop", name)
	var ee *ExitError
	if err != nil && errors.As(err, &ee) && strings.Contains(strings.ToLower(ee.Stderr), "not running") {
		return nil
	}
	return err
}

// Stop shuts the VM down gracefully, then removes the launchd job so that it
// cannot be relaunched, then stops once more (see removeJob).
func (h *Host) Stop(ctx context.Context, name string) error {
	if err := safe.VMName(name); err != nil {
		return err
	}
	_ = h.stopVM(ctx, name)
	if err := h.removeJob(ctx, name); err != nil {
		return err
	}
	return h.stopVM(ctx, name)
}

// Delete stops the VM (best effort), removes the launchd job (an error leaves
// the VM in place, for GARM or the reaper to retry), stops again, deletes the
// VM and removes the run log.
func (h *Host) Delete(ctx context.Context, name string) error {
	if err := safe.VMName(name); err != nil {
		return err
	}
	to := h.cfg.CommandTimeout.Duration
	_ = h.stopVM(ctx, name)
	if err := h.removeJob(ctx, name); err != nil {
		return err
	}
	_ = h.stopVM(ctx, name)
	_, err := h.remote(ctx, to, nil, "", "delete", name)
	if err != nil {
		return err
	}
	// The VM is gone: the log has no further use. Best effort.
	_, _ = h.remoteBin(ctx, to, nil, "", binRm, "-f", h.LogFile(name))
	return nil
}
