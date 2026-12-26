package watch

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestWatchDetectsCreateModifyDelete(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var count atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		Watch(ctx, 25*time.Millisecond, dir, "", nil, func() {
			count.Add(1)
		})
	}()

	time.Sleep(40 * time.Millisecond)
	if err := os.WriteFile(envPath, []byte("TOKEN=initialvalue123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	if err := os.WriteFile(envPath, []byte("TOKEN=updatedvalue456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	_ = os.Remove(envPath)
	time.Sleep(60 * time.Millisecond)

	cancel()
	<-done

	if count.Load() < 3 {
		t.Fatalf("expected at least 3 change events (create, modify, delete), got %d", count.Load())
	}
}
