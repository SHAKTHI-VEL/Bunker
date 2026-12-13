package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func runDoctor(t *testing.T, body string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	argv := append([]string{"--config", writeConfig(t, body), "doctor"}, args...)
	code = Execute(argv, &out, &errb)
	return code, out.String(), errb.String()
}

func TestDoctorInvalidConfigIsAFailingRow(t *testing.T) {
	t.Parallel()

	code, stdout, stderr := runDoctor(t, "databases:\n  a: {type: sqlite}\n")
	if code != ExitError {
		t.Errorf("code = %d, want %d", code, ExitError)
	}
	var rep struct {
		Checks []struct{ Scope, Status, Detail string } `json:"checks"`
	}
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("stdout must be clean JSON: %v\n%s", err, stdout)
	}
	if len(rep.Checks) != 1 || rep.Checks[0].Status != "fail" || !strings.Contains(rep.Checks[0].Detail, "databases.a.type") {
		t.Errorf("report = %+v", rep)
	}
	if !strings.Contains(stderr, "check(s) failed") {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestDoctorUnknownNamesAreUsageErrors(t *testing.T) {
	t.Parallel()

	for _, flag := range []string{"--db", "--storage"} {
		code, stdout, stderr := runDoctor(t, goodConfig, flag, "nope")
		if code != ExitUsage || stdout != "" || !strings.Contains(stderr, "unknown") {
			t.Errorf("%s: code = %d, stdout = %q, stderr = %q", flag, code, stdout, stderr)
		}
	}
}

func TestDoctorTableHasColumns(t *testing.T) {
	t.Parallel()

	// Only the storage is checked: no database, Docker or tools are touched.
	// The s3 backend is not built into the test binary, so the row is a skip.
	code, stdout, _ := runDoctor(t, goodConfig, "--storage", "minio", "-o", "table")
	if code != ExitOK {
		t.Fatalf("code = %d\n%s", code, stdout)
	}
	for _, want := range []string{"SCOPE", "CHECK", "STATUS", "FIX", "storage:minio", "skip"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("table lacks %q:\n%s", want, stdout)
		}
	}
}

func TestDoctorCancelledReturnsAnErrorNotRows(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errb bytes.Buffer
	code := ExecuteContext(ctx, []string{"--config", writeConfig(t, goodConfig), "doctor"}, &out, &errb)
	if code == ExitOK || out.Len() != 0 {
		t.Errorf("code = %d, stdout = %q: a cancelled run must not print a report", code, out.String())
	}
}
