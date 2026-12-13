//go:build unix

package local

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// configureProcess puts the command in its own process group and makes
// cancellation send SIGTERM to the whole group, so wrappers and any children
// get the signal. exec.Cmd.WaitDelay force-kills only the group leader, so
// Run also calls killGroup once the leader is gone.
func configureProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
			return os.ErrProcessDone // already reaped: never signal a stale group id
		}
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM); err != nil {
			if errors.Is(err, syscall.ESRCH) {
				return os.ErrProcessDone
			}
			return err
		}
		return nil
	}
}

// killGroup sends SIGKILL to what is left of the command's process group.
// It is called only after a failure or cancellation. A group id stays
// reserved while any member lives, and ESRCH (nobody left) is ignored.
func killGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
