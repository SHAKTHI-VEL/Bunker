// Package doctor checks that the environment can actually run the configured
// backups: config, database reachability, client tools, Docker, storage
// writability, and key files. It changes nothing except a small probe object
// that it removes from each storage. Every failing row carries a one-line fix.
package doctor

import (
	"fmt"
	"strings"

	"github.com/YOUR_ORG/bunker/internal/output"
)

// Status is the outcome of one check.
type Status string

// Statuses. Skip means the check cannot run yet (a backend that is not built
// in, or a feature not configured); it never fails the run.
const (
	OK   Status = "ok"
	Warn Status = "warn"
	Fail Status = "fail"
	Skip Status = "skip"
)

// Check is one row of the report.
type Check struct {
	Scope  string `json:"scope"` // "config", "db:orders-db", "storage:s3-main", "encryption", "signing"
	Name   string `json:"check"`
	Status Status `json:"status"`
	Detail string `json:"detail,omitempty"`
	Fix    string `json:"fix,omitempty"`

	// dependency marks a failure caused by a missing or incompatible tool, so
	// the exit code is 5 instead of 1.
	dependency bool
}

// Report is everything doctor found.
type Report struct {
	Checks []Check `json:"checks"`
}

func (r *Report) add(c Check) { r.Checks = append(r.Checks, c) }

// Count returns how many checks have status s.
func (r *Report) Count(s Status) int {
	n := 0
	for _, c := range r.Checks {
		if c.Status == s {
			n++
		}
	}
	return n
}

// Table implements output.Tabular.
func (r *Report) Table() output.TableData {
	t := output.TableData{Headers: []string{"SCOPE", "CHECK", "STATUS", "DETAIL", "FIX"}}
	for _, c := range r.Checks {
		t.Rows = append(t.Rows, []string{c.Scope, c.Name, string(c.Status), c.Detail, c.Fix})
	}
	return t
}

// Err is nil when no check failed. Otherwise it names the failures and
// carries exit code 5 if any was a missing or incompatible dependency, and 1
// if not. Warnings and skips never fail the run.
func (r *Report) Err() error {
	var failed []string
	code := 1
	for _, c := range r.Checks {
		if c.Status != Fail {
			continue
		}
		failed = append(failed, c.Scope+": "+c.Name)
		if c.dependency {
			code = 5
		}
	}
	if len(failed) == 0 {
		return nil
	}
	return &FailedError{Failed: failed, code: code}
}

// FailedError is returned by Report.Err.
type FailedError struct {
	Failed []string
	code   int
}

func (e *FailedError) Error() string {
	return fmt.Sprintf("%d check(s) failed (%s): apply the fixes in the report and run 'bunker doctor' again",
		len(e.Failed), strings.Join(e.Failed, ", "))
}

// ExitCode implements cli.ExitCoder.
func (e *FailedError) ExitCode() int { return e.code }
