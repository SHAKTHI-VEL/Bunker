package cli

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestExecute(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "version flag", args: []string{"--version"}, wantCode: ExitOK, wantStdout: "bunker " + Version},
		{name: "help", args: []string{"--help"}, wantCode: ExitOK, wantStdout: "Usage:"},
		{name: "unknown flag", args: []string{"--nope"}, wantCode: ExitUsage, wantStderr: "unknown flag"},
		{name: "unknown command", args: []string{"nope"}, wantCode: ExitUsage, wantStderr: "unknown command"},
		{name: "bad log level", args: []string{"--log-level", "loud"}, wantCode: ExitUsage, wantStderr: "invalid --log-level"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			if got := Execute(tt.args, &stdout, &stderr); got != tt.wantCode {
				t.Fatalf("exit code = %d, want %d (stderr: %s)", got, tt.wantCode, stderr.String())
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
			if tt.wantCode == ExitUsage && strings.Contains(stdout.String(), "error:") {
				t.Errorf("errors must not go to stdout: %q", stdout.String())
			}
		})
	}
}

func TestParseLogLevel(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in      string
		want    slog.Level
		wantErr bool
	}{
		{in: "debug", want: slog.LevelDebug},
		{in: "info", want: slog.LevelInfo},
		{in: "warn", want: slog.LevelWarn},
		{in: "error", want: slog.LevelError},
		{in: "loud", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()
			got, err := parseLogLevel(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && got != tt.want {
				t.Errorf("level = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestLoggerWritesToStderrOnly(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	newLogger(&stderr, slog.LevelInfo).Info("hello")
	if !strings.Contains(stderr.String(), "hello") {
		t.Errorf("log line missing from stderr: %q", stderr.String())
	}
}

func TestExitCodeFor(t *testing.T) {
	t.Parallel()

	if got := exitCodeFor(nil); got != ExitOK {
		t.Errorf("nil error = %d, want %d", got, ExitOK)
	}
	if got := exitCodeFor(&usageError{err: errTest}); got != ExitUsage {
		t.Errorf("usage error = %d, want %d", got, ExitUsage)
	}
	if got := exitCodeFor(errTest); got != ExitError {
		t.Errorf("plain error = %d, want %d", got, ExitError)
	}
}

type testErr struct{}

func (testErr) Error() string { return "boom" }

var errTest = testErr{}
