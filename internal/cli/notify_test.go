package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/YOUR_ORG/bunker/internal/notify"
)

const hookSecret = "T000-B000-very-secret-token"

// hook is a webhook receiver that records every event it is sent.
type hook struct {
	mu     sync.Mutex
	events []notify.Event
	status int
	srv    *httptest.Server
}

func newHook(t *testing.T, status int) *hook {
	t.Helper()
	h := &hook{status: status}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var e notify.Event
		_ = json.Unmarshal(b, &e)
		h.mu.Lock()
		h.events = append(h.events, e)
		h.mu.Unlock()
		w.WriteHeader(h.status)
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *hook) got() []notify.Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]notify.Event(nil), h.events...)
}

func (h *hook) url() string { return h.srv.URL + "/services/" + hookSecret }

// withHook points the environment's webhook variable at h.
func (e *env) withHook(h *hook) {
	e.deps.Getenv = func(k string) string {
		if k == "BUNKER_TEST_HOOK" {
			return h.url()
		}
		return ""
	}
}

const notifyBoth = "notifications: {webhook: {url_env: BUNKER_TEST_HOOK, on: [failure, success]}}\n"

func TestDaemonReportsSuccessAndFailure(t *testing.T) {
	t.Parallel()

	h := newHook(t, 200)
	e := newEnv(t, everySecond+notifyBoth)
	e.withHook(h)
	e.advancingClock()
	code, _, stderr := e.runFor(2500*time.Millisecond, "daemon")
	if code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, stderr)
	}
	evs := h.got()
	if len(evs) < 1 || evs[0].Event != notify.Success {
		t.Fatalf("events = %+v, want a success", evs)
	}
	ev := evs[0]
	if ev.Job != "orders-nightly" || ev.Database != "orders" || ev.Storage != "disk" || !strings.HasPrefix(ev.Key, "orders/") || ev.SizeBytes == 0 || ev.Tool == "" {
		t.Errorf("success event = %+v", ev)
	}
	if strings.Contains(stderr, hookSecret) {
		t.Errorf("the webhook URL's token is in the log:\n%s", stderr)
	}

	// Now every run fails.
	h2 := newHook(t, 200)
	e2 := newEnv(t, everySecond+notifyBoth)
	e2.withHook(h2)
	e2.advancingClock()
	e2.db.dumpErr = errors.New("pg_dump: connection lost")
	if code, _, stderr := e2.runFor(2500*time.Millisecond, "daemon"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, stderr)
	}
	evs = h2.got()
	if len(evs) < 1 || evs[0].Event != notify.Failure || !strings.Contains(evs[0].Error, "pg_dump: connection lost") || evs[0].Key != "" {
		t.Fatalf("events = %+v, want a failure carrying the cause", evs)
	}
	if !strings.Contains(evs[0].Text, "FAILED") {
		t.Errorf("text = %q", evs[0].Text)
	}
}

// With no `on:`, only failures are reported (the documented default).
func TestDefaultReportsFailuresOnly(t *testing.T) {
	t.Parallel()

	h := newHook(t, 200)
	e := newEnv(t, everySecond+"notifications: {webhook: {url_env: BUNKER_TEST_HOOK}}\n")
	e.withHook(h)
	e.advancingClock()
	if code, _, stderr := e.runFor(2500*time.Millisecond, "daemon"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, stderr)
	}
	if evs := h.got(); len(evs) != 0 {
		t.Errorf("successful runs were reported: %+v", evs)
	}
}

// A webhook that is down must not affect the backups or stop the daemon.
func TestUndeliveredNotificationNeverFailsTheBackup(t *testing.T) {
	t.Parallel()

	h := newHook(t, 404) // a 4xx is not retried, so the test stays fast
	e := newEnv(t, everySecond+notifyBoth)
	e.withHook(h)
	e.advancingClock()
	code, _, stderr := e.runFor(2500*time.Millisecond, "daemon")
	if code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "notification not delivered") || !strings.Contains(stderr, "404") {
		t.Errorf("the failed delivery is not in the log:\n%s", stderr)
	}
	if strings.Contains(stderr, hookSecret) {
		t.Errorf("the webhook URL's token is in the log:\n%s", stderr)
	}
	if strings.Contains(stderr, "scheduled run failed") {
		t.Errorf("an undelivered notification made the run fail:\n%s", stderr)
	}
	if countFiles(t, e.root, ".manifest.json") < 1 {
		t.Error("no backup was written")
	}
}

// A run that finds the database locked is a missed backup: report it.
func TestLockedTickIsReportedAsFailure(t *testing.T) {
	t.Parallel()

	h := newHook(t, 200)
	e := newEnv(t, everySecond+notifyBoth)
	e.withHook(h)
	e.advancingClock()
	holdLock(t, e, "db-orders", "bunker backup")
	if code, _, stderr := e.runFor(2500*time.Millisecond, "daemon"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, stderr)
	}
	evs := h.got()
	if len(evs) < 1 || evs[0].Event != notify.Failure || !strings.Contains(evs[0].Error, "holds the lock") {
		t.Errorf("events = %+v", evs)
	}
}

func TestDaemonRefusesAnUnusableWebhookAtStart(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, value string
	}{
		{"variable not set", ""},
		{"not a url", "this is not a url"},
		{"wrong scheme", "ftp://example.com/hook"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, everySecond+notifyBoth)
			e.deps.Getenv = func(k string) string {
				if k == "BUNKER_TEST_HOOK" {
					return tt.value
				}
				return ""
			}
			code, _, stderr := e.runFor(3*time.Second, "daemon")
			if code != ExitUsage || !strings.Contains(stderr, "BUNKER_TEST_HOOK") {
				t.Fatalf("exit = %d, stderr = %s", code, stderr)
			}
			if strings.Contains(stderr, "daemon started") {
				t.Error("the daemon started with a broken webhook")
			}
			if tt.value != "" && strings.Contains(stderr, tt.value) {
				t.Errorf("the error echoes the configured value:\n%s", stderr)
			}
		})
	}
}

func TestBackupNotifyFlag(t *testing.T) {
	t.Parallel()

	h := newHook(t, 200)
	e := newEnv(t, notifyBoth)
	e.withHook(h)

	// Without --notify nothing is sent.
	if code, _, stderr := e.run("backup", "--db", "orders"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, stderr)
	}
	if evs := h.got(); len(evs) != 0 {
		t.Fatalf("a backup without --notify reported: %+v", evs)
	}

	e.advancingClock()
	if code, _, stderr := e.run("backup", "--db", "orders", "--notify"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, stderr)
	}
	evs := h.got()
	if len(evs) != 1 || evs[0].Event != notify.Success || evs[0].Database != "orders" || evs[0].Job != "" {
		t.Fatalf("events = %+v", evs)
	}

	e.db.dumpErr = errors.New("pg_dump: boom")
	if code, _, _ := e.run("backup", "--db", "orders", "--notify"); code != ExitError {
		t.Fatalf("a failing backup exit = %d", code)
	}
	evs = h.got()
	if len(evs) != 2 || evs[1].Event != notify.Failure || !strings.Contains(evs[1].Error, "pg_dump: boom") {
		t.Errorf("events = %+v", evs)
	}
}

func TestBackupNotifyNeedsAWebhook(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	code, _, stderr := e.run("backup", "--db", "orders", "--notify")
	if code != ExitUsage || !strings.Contains(stderr, "notifications.webhook") {
		t.Errorf("exit = %d, stderr = %s", code, stderr)
	}
	if n := countFiles(t, e.root, ""); n != 0 {
		t.Errorf("%d files written by a refused command", n)
	}
}

// recorder is a Notifier that keeps what it is given.
type recorder struct{ events []notify.Event }

func (r *recorder) Notify(_ context.Context, e notify.Event) error {
	r.events = append(r.events, e)
	return nil
}

func TestReportRules(t *testing.T) {
	t.Parallel()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	d := deps{Now: func() time.Time { return time.Date(2026, 12, 13, 2, 0, 0, 0, time.UTC) }}
	res := &backupResult{Key: "orders/a.dump", SizeBytes: 5, Storage: "disk"}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	live := context.Background()

	tests := []struct {
		name      string
		ctx       context.Context
		o         runOutcome
		wantEvent string // "" means nothing is sent
		wantPhase string
	}{
		{"success", live, runOutcome{database: "orders", res: res}, notify.Success, ""},
		{"failure", live, runOutcome{database: "orders", err: errors.New("pg_dump exited 1")}, notify.Failure, notify.PhaseBackup},
		{"a backup stopped by a signal is not a failure", cancelled, runOutcome{database: "orders", err: context.Canceled}, "", ""},
		{"a good backup is reported even as the stop arrives", cancelled, runOutcome{database: "orders", res: res}, notify.Success, ""},
		{"retention failed after a good backup", live, runOutcome{database: "orders", res: res, err: errors.New("prune: boom")}, notify.Failure, notify.PhaseRetention},
		{"retention failure is reported during a stop too", cancelled, runOutcome{database: "orders", res: res, err: errors.New("prune: boom")}, notify.Failure, notify.PhaseRetention},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := &recorder{}
			tt.o.started = d.Now()
			report(tt.ctx, rec, d, log, tt.o)
			if tt.wantEvent == "" {
				if len(rec.events) != 0 {
					t.Fatalf("sent %+v, want nothing", rec.events)
				}
				return
			}
			if len(rec.events) != 1 || rec.events[0].Event != tt.wantEvent || rec.events[0].Phase != tt.wantPhase {
				t.Fatalf("events = %+v, want one %s (phase %q)", rec.events, tt.wantEvent, tt.wantPhase)
			}
		})
	}
	report(live, nil, d, log, runOutcome{database: "orders"}) // a nil notifier is fine
}
