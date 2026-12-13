package notify

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func newHook(t *testing.T, url string, on ...string) *Webhook {
	t.Helper()
	n, err := NewWebhook("HOOK", on, envOf(map[string]string{"HOOK": url}), quiet())
	if err != nil {
		t.Fatal(err)
	}
	w := n.(*Webhook)
	w.backoff = time.Millisecond
	return w
}

type received struct {
	mu   sync.Mutex
	got  []Event
	raw  []string
	path []string
	ct   []string
}

func (r *received) handler(status func(n int) int) http.HandlerFunc {
	var n atomic.Int32
	return func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		var e Event
		_ = json.Unmarshal(b, &e)
		r.mu.Lock()
		r.got = append(r.got, e)
		r.raw = append(r.raw, string(b))
		r.path = append(r.path, req.URL.Path)
		r.ct = append(r.ct, req.Header.Get("Content-Type"))
		r.mu.Unlock()
		w.WriteHeader(status(int(n.Add(1))))
	}
}

func TestNewWebhookRejectsBadConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, env string
		on        []string
		want      string
	}{
		{"unset", "", nil, "is not set"},
		{"not a url", "not a url", nil, "http:// or https://"},
		{"wrong scheme", "ftp://x/y", nil, "http:// or https://"},
		{"no host", "https:///path", nil, "http:// or https://"},
		{"bad event", "https://hooks.example/x", []string{"explode"}, "not supported"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewWebhook("HOOK", tt.on, envOf(map[string]string{"HOOK": tt.env}), quiet())
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
			if tt.env != "" && strings.Contains(err.Error(), tt.env) {
				t.Errorf("the error echoes the configured value: %v", err)
			}
		})
	}
	if n, err := NewWebhook("", nil, envOf(nil), quiet()); n != nil || err != nil {
		t.Errorf("no url_env must mean notifications off, got %v, %v", n, err)
	}
}

func TestPostsTheEvent(t *testing.T) {
	t.Parallel()

	var r received
	srv := httptest.NewServer(r.handler(func(int) int { return 200 }))
	defer srv.Close()
	w := newHook(t, srv.URL+"/services/T000/B000/secret-token", Success, Failure)
	err := w.Notify(context.Background(), Event{
		Event: Success, Job: "orders-nightly", Database: "orders", Storage: "s3-main",
		Key: "orders/2026-12-13T02-00-00.000Z.dump.zst", SizeBytes: 1503238553, DurationMS: 192000,
		Time: time.Date(2026, 12, 13, 2, 0, 0, 0, time.UTC), Tool: "bunker v0.1.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.got) != 1 {
		t.Fatalf("%d requests", len(r.got))
	}
	e := r.got[0]
	if e.Event != Success || e.Database != "orders" || e.Job != "orders-nightly" || e.Key == "" || e.SizeBytes != 1503238553 {
		t.Errorf("event = %+v", e)
	}
	if r.path[0] != "/services/T000/B000/secret-token" || r.ct[0] != "application/json" {
		t.Errorf("path = %q, content type = %q", r.path[0], r.ct[0])
	}
	if !strings.Contains(e.Text, "succeeded") || e.Text != e.Content {
		t.Errorf("text = %q, content = %q", e.Text, e.Content)
	}
}

func TestOnlyEnabledEventsAreSent(t *testing.T) {
	t.Parallel()

	var r received
	srv := httptest.NewServer(r.handler(func(int) int { return 200 }))
	defer srv.Close()
	w := newHook(t, srv.URL, Failure)
	_ = w.Notify(context.Background(), Event{Event: Success, Database: "orders"})
	if len(r.got) != 0 {
		t.Fatalf("a success was sent although only failures are enabled: %+v", r.got)
	}
	if err := w.Notify(context.Background(), Event{Event: Failure, Database: "orders", Error: "pg_dump exited 1"}); err != nil {
		t.Fatal(err)
	}
	if len(r.got) != 1 || !strings.Contains(r.got[0].Text, "FAILED") || !strings.Contains(r.got[0].Text, "pg_dump exited 1") {
		t.Errorf("got %+v", r.got)
	}
}

func TestRetriesTransientFailuresOnly(t *testing.T) {
	t.Parallel()

	var r received
	srv := httptest.NewServer(r.handler(func(n int) int {
		if n < 3 {
			return 503
		}
		return 200
	}))
	defer srv.Close()
	w := newHook(t, srv.URL, Failure)
	if err := w.Notify(context.Background(), Event{Event: Failure, Database: "d"}); err != nil {
		t.Fatalf("two 503s then 200 must succeed: %v", err)
	}
	if len(r.got) != 3 {
		t.Errorf("%d attempts, want 3", len(r.got))
	}

	var bad received
	srv2 := httptest.NewServer(bad.handler(func(int) int { return 404 }))
	defer srv2.Close()
	err := newHook(t, srv2.URL+"/token-abc", Failure).Notify(context.Background(), Event{Event: Failure, Database: "d"})
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("err = %v", err)
	}
	if len(bad.got) != 1 {
		t.Errorf("a 404 was retried %d times", len(bad.got))
	}
	if strings.Contains(err.Error(), "token-abc") || strings.Contains(err.Error(), srv2.URL) {
		t.Errorf("the error leaks the URL: %v", err)
	}

	var always received
	srv3 := httptest.NewServer(always.handler(func(int) int { return 500 }))
	defer srv3.Close()
	if err := newHook(t, srv3.URL, Failure).Notify(context.Background(), Event{Event: Failure, Database: "d"}); err == nil {
		t.Error("a webhook that always fails returned nil")
	}
	if len(always.got) != 3 {
		t.Errorf("%d attempts, want 3", len(always.got))
	}
}

// A redirect must not carry the payload to another host.
func TestRedirectIsNotFollowed(t *testing.T) {
	t.Parallel()

	var elsewhere received
	other := httptest.NewServer(elsewhere.handler(func(int) int { return 200 }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	err := newHook(t, srv.URL, Failure).Notify(context.Background(), Event{Event: Failure, Database: "d"})
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("err = %v", err)
	}
	if len(elsewhere.got) != 0 {
		t.Error("the payload was sent to the redirect target")
	}
}

func TestConnectionErrorDoesNotLeakTheURL(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL + "/very-secret-token"
	srv.Close() // nothing listens any more
	err := newHook(t, url, Failure).Notify(context.Background(), Event{Event: Failure, Database: "d"})
	if err == nil {
		t.Fatal("no error for a dead server")
	}
	if strings.Contains(err.Error(), "very-secret-token") {
		t.Errorf("the error leaks the URL: %v", err)
	}
}

func TestCancelStopsRetrying(t *testing.T) {
	t.Parallel()

	var r received
	srv := httptest.NewServer(r.handler(func(int) int { return 500 }))
	defer srv.Close()
	w := newHook(t, srv.URL, Failure)
	w.backoff = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := w.Notify(ctx, Event{Event: Failure, Database: "d"}); err == nil {
		t.Fatal("expected an error")
	}
	if time.Since(start) > 5*time.Second {
		t.Error("a cancelled notification kept waiting")
	}
}

func TestLongErrorsAreTruncated(t *testing.T) {
	t.Parallel()

	var r received
	srv := httptest.NewServer(r.handler(func(int) int { return 200 }))
	defer srv.Close()
	long := strings.Repeat("x", 50000)
	if err := newHook(t, srv.URL, Failure).Notify(context.Background(), Event{Event: Failure, Database: "d", Error: long}); err != nil {
		t.Fatal(err)
	}
	if len(r.raw[0]) > 2000 || !strings.Contains(r.got[0].Error, "(cut)") {
		t.Errorf("payload is %d bytes, error %d bytes", len(r.raw[0]), len(r.got[0].Error))
	}
}

func TestCleanMakesErrorTextSafeForChat(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, in string
		check    func(string) bool
	}{
		{"first line only", "pg_dump: error: boom\nDETAIL:  Failing row contains (1, secret).\nCONTEXT: COPY t", func(s string) bool {
			return s == "pg_dump: error: boom"
		}},
		{"mentions defused", "@everyone <!channel> <@U123> look", func(s string) bool {
			return !strings.Contains(s, "@everyone") && !strings.Contains(s, "<!channel>") && !strings.Contains(s, "<@U123>")
		}},
		{"control characters dropped", "bad\x1b[2Jtext\u202e", func(s string) bool { return s == "bad[2Jtext" }},
		{"cut on a rune boundary", strings.Repeat("é", 1000), func(s string) bool {
			return strings.HasSuffix(s, "...(cut)") && len([]rune(s)) == maxErrorText+len([]rune("...(cut)"))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := Clean(tt.in); !tt.check(got) {
				t.Errorf("Clean(%q) = %q", tt.in, got)
			}
		})
	}
}

func TestPayloadForARetentionFailureAndMentions(t *testing.T) {
	t.Parallel()

	var r received
	srv := httptest.NewServer(r.handler(func(int) int { return 200 }))
	defer srv.Close()
	err := newHook(t, srv.URL, Failure).Notify(context.Background(), Event{
		Event: Failure, Phase: PhaseRetention, Database: "orders", Key: "orders/x.dump", Error: "the backup succeeded but applying retention failed: @here",
	})
	if err != nil {
		t.Fatal(err)
	}
	e := r.got[0]
	if e.Phase != PhaseRetention || !strings.Contains(e.Text, "OK, retention FAILED") || strings.Contains(e.Text, "@here") {
		t.Errorf("event = %+v", e)
	}
	if !strings.Contains(r.raw[0], `"allowed_mentions":{"parse":[]}`) {
		t.Errorf("Discord would ping people: %s", r.raw[0])
	}
}
