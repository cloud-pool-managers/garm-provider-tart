// Package host drives Tart on the dedicated Mac over SSH. Every process
// start goes through the Runner seam so tests can fake ssh and tart.
package host

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

// maxOutput bounds captured stdout/stderr of any single command.
const maxOutput = 4 << 20

// Result is a finished command.
type Result struct {
	Stdout, Stderr []byte
}

// ExitError is a command that ran and failed.
type ExitError struct {
	Code   int
	Stderr string
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("exit status %d: %s", e.Code, strings.TrimSpace(e.Stderr))
}

// Runner starts a local process. stdin may be nil. The implementation must
// honour ctx cancellation (killing the process).
type Runner interface {
	Run(ctx context.Context, name string, args []string, stdin []byte) (Result, error)
}

// OSRunner is the production Runner (os/exec). Arguments are passed as an
// argv vector, never through a local shell.
type OSRunner struct{}

type capped struct {
	buf bytes.Buffer
	n   int
}

func (c *capped) Write(p []byte) (int, error) {
	if c.n+len(p) > maxOutput {
		return 0, errors.New("command output exceeds limit")
	}
	c.n += len(p)
	return c.buf.Write(p)
}

// Run implements Runner.
func (OSRunner) Run(ctx context.Context, name string, args []string, stdin []byte) (Result, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb capped
	cmd.Stdout, cmd.Stderr = &out, &errb
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	} else {
		cmd.Stdin = io.NopCloser(bytes.NewReader(nil))
	}
	err := cmd.Run()
	res := Result{Stdout: out.buf.Bytes(), Stderr: errb.buf.Bytes()}
	if err != nil {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return res, &ExitError{Code: ee.ExitCode(), Stderr: errb.buf.String()}
		}
		return res, err
	}
	return res, nil
}
