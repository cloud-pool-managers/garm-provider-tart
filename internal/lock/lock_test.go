//go:build unix

package lock

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestExclusive(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, err := Acquire(ctx, p, time.Second, 10*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(ctx, p, 100*time.Millisecond, 10*time.Millisecond); err == nil {
		t.Fatal("second holder admitted")
	}
	a.Release()
	b, err := Acquire(ctx, p, time.Second, 10*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	b.Release()
}

func TestRefusesSymlink(t *testing.T) {
	d := t.TempDir()
	target := filepath.Join(d, "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(d, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(context.Background(), link, time.Second, 10*time.Millisecond); err == nil {
		t.Fatal("symlinked lock file followed")
	}
}

func TestOpenErrorIsReturned(t *testing.T) {
	_, err := Acquire(context.Background(), filepath.Join(t.TempDir(), "no", "such", "l"), time.Second, time.Millisecond)
	if !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("want ENOENT from open, got %v", err)
	}
	d := t.TempDir()
	if err := os.Symlink(filepath.Join(d, "x"), filepath.Join(d, "link")); err != nil {
		t.Fatal(err)
	}
	_, err = Acquire(context.Background(), filepath.Join(d, "link"), time.Second, time.Millisecond)
	if !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("want ELOOP from open, got %v", err)
	}
}

func TestHardFlockErrorStopsAtOnce(t *testing.T) {
	old := flock
	defer func() { flock = old }()
	calls := 0
	flock = func(int, int) error { calls++; return syscall.EBADF }
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := Acquire(ctx, filepath.Join(t.TempDir(), "l"), time.Hour, time.Millisecond)
	if !errors.Is(err, syscall.EBADF) {
		t.Fatalf("want EBADF, got %v", err)
	}
	if calls != 1 {
		t.Fatalf("hard error retried: %d calls", calls)
	}
}

func TestEINTRAndEWOULDBLOCKAreRetried(t *testing.T) {
	old := flock
	defer func() { flock = old }()
	seq := []error{syscall.EINTR, syscall.EWOULDBLOCK, nil}
	calls := 0
	flock = func(int, int) error { e := seq[calls]; calls++; return e }
	l, err := Acquire(context.Background(), filepath.Join(t.TempDir(), "l"), time.Hour, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	l.Release()
	if calls != 3 {
		t.Fatalf("calls = %d, want 3", calls)
	}
}

func TestTimeoutIsReportedNotContext(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	a, err := Acquire(context.Background(), p, time.Second, 5*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Release()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	_, err = Acquire(ctx, p, 100*time.Millisecond, 5*time.Millisecond)
	if err != nil && !strings.Contains(err.Error(), "another CreateInstance holds") {
		t.Fatalf("want the another-CreateInstance-holds error, got %v", err)
	}
	if err == nil || errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "holds") {
		t.Fatalf("want the lock timeout error, got %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("timeout took %s", d)
	}
}

func TestContextCancel(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	a, err := Acquire(context.Background(), p, time.Second, 10*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Release()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Acquire(ctx, p, time.Minute, 10*time.Millisecond); err == nil {
		t.Fatal("cancelled ctx acquired")
	}
}

// Releasing a lock that was never taken (nil or zero) is a no-op, not a panic.
func TestReleaseOfAnUntakenLockIsANoop(t *testing.T) {
	var nilLock *Lock
	for name, l := range map[string]*Lock{"nil": nilLock, "zero": {}} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s lock: Release panicked: %v", name, r)
				}
			}()
			l.Release()
		}()
	}
}
