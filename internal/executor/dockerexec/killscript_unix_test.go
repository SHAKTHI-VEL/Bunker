//go:build unix

package dockerexec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/YOUR_ORG/bunker/internal/executor/executil"
)

// These tests run the real executil.KillScript against real processes on this host.

func runKillScript(t *testing.T, marker string, env ...string) int {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), "/bin/sh", "-c", executil.KillScript, "sh", marker)
	cmd.Env = env
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee):
		return ee.ExitCode()
	default:
		t.Fatalf("running the script: %v", err)
		return -1
	}
}

func needProc(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("/proc/self/environ"); err != nil {
		t.Skip("needs /proc")
	}
}

// start launches a process that ignores SIGTERM, carrying marker in its environment.
func start(t *testing.T, marker string) *exec.Cmd {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), "/bin/sh", "-c", `trap "" TERM; exec sleep 60`)
	cmd.Env = []string{"PATH=/usr/bin:/bin", marker}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	time.Sleep(100 * time.Millisecond) // let it exec and install the trap
	return cmd
}

func TestKillScriptKillsMarkedProcessesEvenIfTheyIgnoreSIGTERM(t *testing.T) {
	t.Parallel()
	needProc(t)

	marker := markerKey + "=testmarker-kills"
	target := start(t, marker)
	bystander := exec.CommandContext(context.Background(), "sleep", "60") // no marker
	if err := bystander.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bystander.Process.Kill(); _ = bystander.Wait() })

	if code := runKillScript(t, marker, "PATH=/usr/bin:/bin"); code != 0 {
		t.Fatalf("script exit = %d, want 0", code)
	}
	err := target.Wait()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Errorf("target ended with %v, want it killed by SIGKILL after ignoring SIGTERM", err)
	}
	if err := bystander.Process.Signal(syscall.Signal(0)); err != nil {
		t.Errorf("an unmarked process was killed: %v", err)
	}
}

func TestKillScriptTerminatesProcessesThatHandleSIGTERM(t *testing.T) {
	t.Parallel()
	needProc(t)

	marker := markerKey + "=testmarker-term"
	cmd := exec.CommandContext(context.Background(), "sleep", "60")
	cmd.Env = []string{"PATH=/usr/bin:/bin", marker}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	if code := runKillScript(t, marker, "PATH=/usr/bin:/bin"); code != 0 {
		t.Fatalf("script exit = %d, want 0", code)
	}
	// It should have been stopped by the polite signal, not escalated to KILL.
	err := cmd.Wait()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.Sys().(syscall.WaitStatus).Signal() != syscall.SIGTERM {
		t.Errorf("process ended with %v, want SIGTERM", err)
	}
}

func TestKillScriptCatchesChildrenForkedAfterTheFirstScan(t *testing.T) {
	t.Parallel()
	needProc(t)

	// A parent that dies on SIGTERM but first leaves behind a marked child
	// that was not there when the script scanned: the final scan must find it.
	marker := markerKey + "=testmarker-fork"
	parent := exec.CommandContext(context.Background(), "/bin/sh", "-c",
		`trap 'sleep 60 & echo $! > "$PIDFILE"; exit 0' TERM; while :; do sleep 0.05; done`)
	pidfile := t.TempDir() + "/child.pid"
	parent.Env = []string{"PATH=/usr/bin:/bin", marker, "PIDFILE=" + pidfile}
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = parent.Process.Kill(); _ = parent.Wait() })
	time.Sleep(150 * time.Millisecond)

	if code := runKillScript(t, marker, "PATH=/usr/bin:/bin"); code != 0 {
		t.Fatalf("script exit = %d, want 0", code)
	}
	_ = parent.Wait()
	data, err := os.ReadFile(pidfile)
	if err != nil {
		t.Fatalf("the parent never forked its child: %v", err)
	}
	var pid int
	if _, err := fmt.Sscanf(string(data), "%d", &pid); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for procAlive(pid) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("child %d forked after the first scan survived", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// procAlive reports whether pid is a running (non-zombie) process.
func procAlive(pid int) bool {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	s := string(data)
	i := strings.LastIndexByte(s, ')')
	return i >= 0 && i+2 < len(s) && s[i+2] != 'Z'
}

func TestKillScriptReportsNothingFound(t *testing.T) {
	t.Parallel()
	needProc(t)

	if code := runKillScript(t, markerKey+"=no-such-marker-xyz", "PATH=/usr/bin:/bin"); code != executil.ExitNothingFound {
		t.Errorf("exit = %d, want %d", code, executil.ExitNothingFound)
	}
}

func TestKillScriptReportsMissingTools(t *testing.T) {
	t.Parallel()

	// With an empty PATH the script cannot find tr or grep.
	if code := runKillScript(t, markerKey+"=x", "PATH="); code != executil.ExitMissingTools {
		t.Errorf("exit = %d, want %d", code, executil.ExitMissingTools)
	}
}

func TestKillScriptDoesNotMatchAnotherMarkerThatSharesAPrefix(t *testing.T) {
	t.Parallel()
	needProc(t)

	other := start(t, markerKey+"=abc123-extra")
	if code := runKillScript(t, markerKey+"=abc123", "PATH=/usr/bin:/bin"); code != executil.ExitNothingFound {
		t.Errorf("exit = %d, want %d (nothing has exactly that marker)", code, executil.ExitNothingFound)
	}
	if err := other.Process.Signal(syscall.Signal(0)); err != nil {
		t.Errorf("a process with a different marker was killed: %v", err)
	}
}
