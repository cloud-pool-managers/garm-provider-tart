//go:build unix

package lock

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExclusive(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	ctx := context.Background()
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
