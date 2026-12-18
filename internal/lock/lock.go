//go:build unix

// Package lock serialises CreateInstance processes. GARM starts one provider
// process per command, so the 2-VM cap cannot live in memory: an advisory
// flock on a file makes "count, then clone" atomic across processes.
package lock

import (
	"context"
	"fmt"
	"os"
	"syscall"
	"time"
)

// flock is a seam so tests can inject errors a real file never yields.
var flock = syscall.Flock

// Lock is a held exclusive lock.
type Lock struct{ f *os.File }

// Acquire takes the lock at path, waiting at most timeout (and ctx).
func Acquire(ctx context.Context, path string, timeout, poll time.Duration) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock: %w", err)
	}
	deadline := time.Now().Add(timeout)
	for {
		err := flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return &Lock{f: f}, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EINTR {
			f.Close()
			return nil, fmt.Errorf("lock: %w", err)
		}
		if time.Now().Add(poll).After(deadline) {
			f.Close()
			return nil, fmt.Errorf("lock: another CreateInstance holds %s after %s", path, timeout)
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(poll):
		}
	}
}

// Release drops the lock.
func (l *Lock) Release() {
	if l == nil || l.f == nil {
		return
	}
	_ = syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	_ = l.f.Close()
}
