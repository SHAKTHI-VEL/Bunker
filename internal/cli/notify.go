package cli

import (
	"context"
	"log/slog"
	"os"
	"time"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/notify"
)

// newNotifier builds the webhook notifier from notifications.webhook. It returns a nil
// notifier when notifications are not configured. A configured but unusable webhook
// (variable unset, not an http(s) URL) is a usage error, so it is caught at start.
func newNotifier(cfg *config.Config, d deps, log *slog.Logger) (notify.Notifier, error) {
	w := cfg.Notifications.Webhook
	getenv := d.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	n, err := notify.NewWebhook(w.URLEnv, w.On, getenv, log)
	if err != nil {
		return nil, &usageError{err: err}
	}
	return n, nil
}

// runOutcome is what one backup run reports to the notifier.
type runOutcome struct {
	job, database, storage string
	res                    *backupResult // set once the backup itself succeeded
	err                    error         // nil when the whole run succeeded
	started                time.Time
}

// report sends the outcome. A stop signal is not a failure, and a notification that cannot
// be delivered is logged and never changes the result of the backup.
func report(ctx context.Context, n notify.Notifier, d deps, log *slog.Logger, o runOutcome) {
	if n == nil {
		return
	}
	// A backup stopped by Ctrl-C or SIGTERM did not fail, it was stopped. But once the
	// backup itself has succeeded the run is reported whatever happens next.
	if o.err != nil && o.res == nil && ctx.Err() != nil {
		return
	}
	host, _ := os.Hostname()
	ev := notify.Event{
		Event: notify.Success, Job: o.job, Database: o.database, Storage: o.storage,
		DurationMS: d.Now().Sub(o.started).Milliseconds(), Time: d.Now().UTC(), Host: host, Tool: "bunker " + Version,
	}
	if o.res != nil {
		ev.Key, ev.SizeBytes, ev.Storage = o.res.Key, o.res.SizeBytes, o.res.Storage
		ev.DurationMS = o.res.DurationMS
	}
	if o.err != nil {
		ev.Event, ev.Error, ev.Phase = notify.Failure, o.err.Error(), notify.PhaseBackup
		if o.res != nil {
			ev.Phase = notify.PhaseRetention
		}
	}
	// The run may have been stopped just now; the message still deserves its few seconds.
	nctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := n.Notify(nctx, ev); err != nil {
		log.Warn("notification not delivered", "event", ev.Event, "error", err)
	}
}
