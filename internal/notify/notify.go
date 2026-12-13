// Package notify tells an operator how a backup run went, through a webhook.
//
// The webhook URL usually holds a secret token, so it comes only from an
// environment variable, and it is never logged or put into an error: anything an
// http client reports about a failed request is reduced to its cause. A
// notification that cannot be delivered is reported to the caller, who logs it and
// moves on: it never turns a good backup into a failed one.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Event names accepted in the config.
const (
	Success = "success"
	Failure = "failure"
)

// maxErrorText bounds the error text sent out: a failed pg_dump can be chatty.
const maxErrorText = 300

// Phases of a run that can fail.
const (
	PhaseBackup    = "backup"
	PhaseRetention = "retention" // the backup itself succeeded
)

// Event is what one run reports. JSON field names are the webhook contract.
type Event struct {
	Event      string    `json:"event"` // "success" or "failure"
	Job        string    `json:"job,omitempty"`
	Database   string    `json:"database"`
	Storage    string    `json:"storage,omitempty"`
	Key        string    `json:"key,omitempty"`
	SizeBytes  int64     `json:"size_bytes,omitempty"`
	DurationMS int64     `json:"duration_ms,omitempty"`
	Error      string    `json:"error,omitempty"`
	Phase      string    `json:"phase,omitempty"` // for a failure: "backup", or "retention" when the backup succeeded
	Time       time.Time `json:"time"`
	Host       string    `json:"host,omitempty"`
	Tool       string    `json:"tool"`
	// Text and Content carry the same one-line summary: Slack and Mattermost read
	// "text", Discord reads "content". Other receivers ignore both.
	Text    string `json:"text"`
	Content string `json:"content"`
	// AllowedMentions tells Discord not to ping anyone for text inside the message.
	AllowedMentions struct {
		Parse []string `json:"parse"`
	} `json:"allowed_mentions"`
}

// Clean makes error text fit for a chat channel: the first line only (a tool's own
// DETAIL and CONTEXT lines stay in the local log), printable characters, no mention or
// link syntax that could ping people, cut on a character boundary.
func Clean(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	s = strings.NewReplacer("@", "@\u200b", "<!", "< !", "<@", "< @", "<#", "< #").Replace(s)
	if utf8.RuneCountInString(s) > maxErrorText {
		r := []rune(s)
		s = string(r[:maxErrorText]) + "...(cut)"
	}
	return s
}

// Summary fills Text and Content (and trims Error) from the other fields.
func (e *Event) Summary() {
	e.Error = Clean(e.Error)
	e.AllowedMentions.Parse = []string{}
	who := "database " + e.Database
	if e.Job != "" {
		who = fmt.Sprintf("%s (job %s)", who, e.Job)
	}
	var s string
	switch e.Event {
	case Success:
		s = fmt.Sprintf("bunker: backup of %s succeeded", who)
		if e.Key != "" {
			s += ": " + e.Key
		}
	default:
		s = fmt.Sprintf("bunker: backup of %s FAILED", who)
		if e.Phase == PhaseRetention {
			s = fmt.Sprintf("bunker: backup of %s OK, retention FAILED", who)
		}
		if e.Error != "" {
			s += ": " + e.Error
		}
	}
	e.Text, e.Content = s, s
}

// Notifier delivers events. A nil Notifier is valid and does nothing.
type Notifier interface {
	Notify(ctx context.Context, e Event) error
}

// Webhook posts events as JSON to a URL.
type Webhook struct {
	url      string
	on       []string
	client   *http.Client
	attempts int
	backoff  time.Duration
	log      *slog.Logger
}

// NewWebhook reads the URL from the environment variable urlEnv (through getenv)
// and delivers only the events listed in on. It returns a nil Notifier when urlEnv
// is empty (notifications off). The variable must hold an http or https URL.
func NewWebhook(urlEnv string, on []string, getenv func(string) string, log *slog.Logger) (Notifier, error) {
	if urlEnv == "" {
		return nil, nil
	}
	raw := strings.TrimSpace(getenv(urlEnv))
	if raw == "" {
		return nil, fmt.Errorf("notifications.webhook.url_env: the environment variable %s is not set (it must hold the webhook URL)", urlEnv)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		// Never echo the value: it may be a malformed secret.
		return nil, fmt.Errorf("notifications.webhook.url_env: %s must hold an http:// or https:// URL", urlEnv)
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		log.Warn("the webhook URL uses http: notifications (and any token in the URL) travel unencrypted; use https outside a trusted network")
	}
	for _, ev := range on {
		if ev != Success && ev != Failure {
			return nil, fmt.Errorf("notifications.webhook.on: %q is not supported (use success or failure)", ev)
		}
	}
	return &Webhook{
		url: raw, on: slices.Clone(on), log: log, attempts: 3, backoff: time.Second,
		client: &http.Client{
			Timeout: 10 * time.Second,
			// A redirect could send the payload (and its token) somewhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// Notify posts e if its kind is enabled, retrying transient failures. The error never
// contains the URL.
func (w *Webhook) Notify(ctx context.Context, e Event) error {
	if !slices.Contains(w.on, e.Event) {
		return nil
	}
	e.Summary()
	body, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("encoding the notification: %w", err)
	}
	var last error
	for attempt := 1; attempt <= w.attempts; attempt++ {
		retry, err := w.post(ctx, body)
		if err == nil {
			return nil
		}
		last = err
		if !retry || attempt == w.attempts {
			break
		}
		select {
		case <-time.After(w.backoff * time.Duration(attempt)):
		case <-ctx.Done():
			return fmt.Errorf("sending the notification: %w", ctx.Err())
		}
	}
	return fmt.Errorf("sending the %s notification failed: %w", e.Event, last)
}

// post makes one attempt and says whether trying again could help.
func (w *Webhook) post(ctx context.Context, body []byte) (retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return false, errors.New("building the request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "bunker")
	resp, err := w.client.Do(req)
	if err != nil {
		// *url.Error carries the URL: keep only what went wrong.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return ctx.Err() == nil, fmt.Errorf("the request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return false, nil
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return false, fmt.Errorf("the webhook answered %d, a redirect, which is not followed", resp.StatusCode)
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return true, fmt.Errorf("the webhook answered %d", resp.StatusCode)
	default:
		return false, fmt.Errorf("the webhook answered %d (check the URL and its token)", resp.StatusCode)
	}
}
