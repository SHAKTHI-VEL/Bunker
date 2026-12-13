//go:build !unix

package local

import "os/exec"

// configureProcess keeps the default cancellation (kill) on platforms
// without process groups.
func configureProcess(*exec.Cmd) {}

// killGroup does nothing where there are no process groups.
func killGroup(*exec.Cmd) {}
