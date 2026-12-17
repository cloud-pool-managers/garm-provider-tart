package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloud-pool-managers/garm-provider-tart/internal/config"
	"github.com/cloud-pool-managers/garm-provider-tart/internal/host"
	"github.com/cloud-pool-managers/garm-provider-tart/provider"
)

func setEnv(t *testing.T, cmd, cfg string) {
	t.Helper()
	t.Setenv("GARM_COMMAND", cmd)
	t.Setenv("GARM_CONTROLLER_ID", "ctrl")
	t.Setenv("GARM_POOL_ID", "11111111-2222-3333-4444-555555555555")
	t.Setenv("GARM_PROVIDER_CONFIG_FILE", cfg)
	t.Setenv("GARM_INSTANCE_ID", "x")
}

func writeCfg(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	toml := "host = \"127.0.0.1\"\nport = 2222\nuser = \"u\"\n" +
		"key_file = \"" + filepath.Join(dir, "id") + "\"\n" +
		"known_hosts_file = \"" + filepath.Join(dir, "kh") + "\"\n" +
		"base_image = \"ghcr.io/cirruslabs/macos-sequoia-base:latest\"\n"
	p := filepath.Join(dir, "provider.toml")
	if err := os.WriteFile(p, []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// runCapture runs run() with stderr captured.
func runCapture(t *testing.T) (int, string) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = f
	code := run()
	os.Stderr = old
	_ = f.Close()
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return code, string(b)
}

func TestRunBadEnvironment(t *testing.T) {
	// A valid config file but no GARM_COMMAND: only the environment is wrong.
	setEnv(t, "", writeCfg(t))
	code, msg := runCapture(t)
	if code != 1 || !strings.Contains(msg, "GARM_COMMAND") {
		t.Fatalf("exit %d, stderr %q", code, msg)
	}
}

func TestRunMissingConfig(t *testing.T) {
	setEnv(t, "GetVersion", filepath.Join(t.TempDir(), "absent.toml"))
	if got := run(); got != 1 {
		t.Fatalf("exit %d, want 1", got)
	}
}

func TestRunInvalidConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "provider.toml")
	if err := os.WriteFile(p, []byte("host = \"\"\nport = 99999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setEnv(t, "GetVersion", p)
	if got := run(); got != 1 {
		t.Fatalf("exit %d, want 1", got)
	}
}

func TestRunGetVersionSucceeds(t *testing.T) {
	setEnv(t, "GetVersion", writeCfg(t))
	if got := run(); got != 0 {
		t.Fatalf("exit %d, want 0", got)
	}
}

func TestRunCommandFailureIsNonZero(t *testing.T) {
	// CreateInstance with an empty stdin cannot parse: no ssh is attempted.
	setEnv(t, "CreateInstance", writeCfg(t))
	code, msg := runCapture(t)
	if code == 0 || !strings.Contains(msg, "stdin") {
		t.Fatalf("exit %d, stderr %q", code, msg)
	}
}

type failRunner struct{}

func (failRunner) Run(context.Context, string, []string, []byte) (host.Result, error) {
	return host.Result{}, errors.New("fake ssh down")
}

func TestRunProviderErrorIsReported(t *testing.T) {
	cfg, err := config.Load(writeCfg(t))
	if err != nil {
		t.Fatal(err)
	}
	old := loadProvider
	defer func() { loadProvider = old }()
	loadProvider = func(_, id string) (any, error) {
		return provider.New(cfg, id, failRunner{}), nil
	}
	setEnv(t, "ListInstances", writeCfg(t))
	code, msg := runCapture(t)
	if code == 0 || !strings.Contains(msg, "fake ssh down") {
		t.Fatalf("exit %d, stderr %q", code, msg)
	}
}

func TestMainUsesOsExit(t *testing.T) {
	setEnv(t, "GetVersion", writeCfg(t))
	old := osExit
	defer func() { osExit = old }()
	code := -1
	osExit = func(c int) { code = c }
	main()
	if code != 0 {
		t.Fatalf("code %d", code)
	}
}
