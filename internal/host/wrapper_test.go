//go:build unix

package host

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The wrapper runs tart, then removes its own launchd label (so a graceful
// `tart stop` is not followed by a KeepAlive relaunch), and returns tart's
// exit status. Stubs record the order of the two commands.
func TestWrapperRunsTartThenRemovesItsLabel(t *testing.T) {
	dir := t.TempDir()
	trace := filepath.Join(dir, "trace")
	stub := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tart := stub("tart", `echo "tart $*" >> "`+trace+`"; exit 3`)
	lctl := stub("launchctl", `echo "launchctl $*" >> "`+trace+`"`)
	script := filepath.Join(dir, "run-vm.sh")
	if err := os.WriteFile(script, []byte(WrapperScript), 0o600); err != nil {
		t.Fatal(err)
	}
	err := exec.Command("/bin/sh", script, "garm.tart.vm", lctl, tart, "vm").Run()
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 3 {
		t.Fatalf("want tart's exit status 3, got %v", err)
	}
	b, rerr := os.ReadFile(trace)
	if rerr != nil {
		t.Fatal(rerr)
	}
	want := "tart run --no-graphics vm\nlaunchctl remove garm.tart.vm\n"
	if string(b) != want {
		t.Fatalf("trace %q, want %q", b, want)
	}
	if strings.Contains(WrapperScript, "$(") || strings.Contains(WrapperScript, "`") {
		t.Fatal("the wrapper must interpolate nothing")
	}
}
