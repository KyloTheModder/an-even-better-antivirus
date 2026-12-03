package fanwatch

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A panic in OnOpen is logged instead of crashing, held or not.
func TestPanicJudgingAnOpenIsContained(t *testing.T) {
	for _, held := range []bool{false, true} {
		t.Run(fmt.Sprintf("held=%v", held), func(t *testing.T) {
			var mu sync.Mutex
			var logged []string
			w := &Watcher{
				OnOpen:  func(Event) bool { panic("boom") },
				Timeout: 5 * time.Second,
				Logf: func(format string, args ...any) {
					mu.Lock()
					logged = append(logged, fmt.Sprintf(format, args...))
					mu.Unlock()
				},
			}
			fd, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			// FAN_OPEN: no fanotify group to answer here.
			w.decide(int32(fd), unix.FAN_OPEN, Event{PID: 1, Path: "/bait", Held: held})
			mu.Lock()
			defer mu.Unlock()
			if len(logged) != 1 || !strings.Contains(logged[0], "PANIC") || !strings.Contains(logged[0], "boom") {
				t.Fatalf("logged %q, want the panic", logged)
			}
		})
	}
}
