package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const goodConfig = `
databases:
  orders:
    type: postgres
    database: orders
    executor: {type: docker-exec, container: pg}
storages:
  local: {type: local, path: /backups}
  minio: {type: s3, bucket: b, endpoint: "https://minio:9000"}
defaults: {storage: local}
`

// showConfig is invalid on purpose: `config show` must still print it, masked.
const showConfig = `
storages:
  minio: {type: s3, bucket: b, endpoint: "https://key:topsecret@minio:9000"}
databases:
  orders: {type: postgres, database: orders}
`

func TestConfigValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		body       string
		extraArgs  []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "valid json", body: goodConfig, wantCode: ExitOK, wantStdout: `"status": "valid"`},
		{name: "valid table", body: goodConfig, extraArgs: []string{"-o", "table"}, wantCode: ExitOK, wantStdout: "STATUS"},
		{name: "valid csv", body: goodConfig, extraArgs: []string{"-o", "csv"}, wantCode: ExitOK, wantStdout: "PATH,STATUS"},
		{name: "invalid reports problems on stderr", body: "databases:\n  a: {type: sqlite}\n", wantCode: ExitError, wantStderr: "databases.a.type"},
		{name: "unparsable", body: "bogus: 1\n", wantCode: ExitError, wantStderr: "invalid keys"},
		{name: "bad output flag", body: goodConfig, extraArgs: []string{"-o", "xml"}, wantCode: ExitUsage, wantStderr: "invalid output format"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			args := append([]string{"config", "validate", "--config", writeConfig(t, tt.body)}, tt.extraArgs...)
			var stdout, stderr bytes.Buffer
			if got := Execute(args, &stdout, &stderr); got != tt.wantCode {
				t.Fatalf("exit code = %d, want %d (stderr: %s)", got, tt.wantCode, stderr.String())
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
			if tt.wantCode != ExitOK && stdout.Len() != 0 {
				t.Errorf("stdout must stay empty on failure: %q", stdout.String())
			}
		})
	}
}

func TestConfigValidateMissingFile(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	code := Execute([]string{"config", "validate", "--config", filepath.Join(t.TempDir(), "none.yaml")}, &stdout, &stderr)
	if code != ExitError || !strings.Contains(stderr.String(), "pass --config FILE") {
		t.Errorf("code = %d, stderr = %q, want exit 1 with a next step", code, stderr.String())
	}
}

func TestConfigShowRedactsAndIsJSON(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if code := Execute([]string{"config", "show", "--config", writeConfig(t, showConfig)}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "topsecret") {
		t.Errorf("show leaked endpoint credentials: %s", stdout.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("stdout is not clean JSON: %v\n%s", err, stdout.String())
	}
	if _, ok := parsed["databases"]; !ok {
		t.Errorf("databases missing from %v", parsed)
	}
}

func TestConfigUnknownSubcommand(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if code := Execute([]string{"config", "nope"}, &stdout, &stderr); code != ExitUsage {
		t.Errorf("exit code = %d, want %d", code, ExitUsage)
	}
}
