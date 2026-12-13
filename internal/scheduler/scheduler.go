// Package scheduler runs named jobs on cron schedules for `bunker daemon`, on
// robfig/cron/v3 with standard 5-field expressions.
//
// Rules it enforces so a job function stays simple:
//   - a job that is still running when its next tick arrives is skipped (logged
//     as a warning), never run twice at once, and never queued up behind itself;
//   - a panic in a job is logged and does not take the daemon down;
//   - cancelling the context cancels every running job (which kills a child
//     pg_dump, rule 11) and Run returns only after they have finished.
//
// The overlap guard is per process. Two daemons (or a daemon and a cron-driven
// `bunker backup`) are not coordinated here; that is the locking item.
package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync/atomic"
	"time"

	"github.com/robfig/cron/v3"
)

// Job is one scheduled task.
type Job struct {
	Name     string
	Spec     string         // 5-field cron expression, or @every / @daily style descriptors
	Location *time.Location // nil means the machine's local time
	// Run does the work. ctx is cancelled on shutdown; a returned error is logged.
	Run func(ctx context.Context) error
}

// Scheduler owns the cron instance. Build it with New and call Run once.
type Scheduler struct {
	log  *slog.Logger
	cron *cron.Cron
	jobs []Job
	next map[string]cron.EntryID

	ctx     context.Context //nolint:containedctx // the jobs' parent context, set by Run
	started atomic.Bool
}

// New validates every job's schedule and registers the jobs.
func New(log *slog.Logger, jobs []Job) (*Scheduler, error) {
	s := &Scheduler{log: log, jobs: jobs, next: map[string]cron.EntryID{}}
	s.cron = cron.New(cron.WithParser(cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)))
	seen := map[string]bool{}
	for _, j := range jobs {
		if j.Name == "" || j.Run == nil {
			return nil, errors.New("a scheduled job needs a name and a function")
		}
		if seen[j.Name] {
			return nil, fmt.Errorf("duplicate job name %q", j.Name)
		}
		seen[j.Name] = true
		spec := j.Spec
		if j.Location != nil {
			spec = "CRON_TZ=" + j.Location.String() + " " + spec
		}
		var running atomic.Bool
		id, err := s.cron.AddFunc(spec, func() { s.fire(j, &running) })
		if err != nil {
			return nil, fmt.Errorf("job %q: schedule %q: %w", j.Name, j.Spec, err)
		}
		s.next[j.Name] = id
	}
	return s, nil
}

// Next returns when each job runs next, by job name. Valid after New.
func (s *Scheduler) Next() map[string]time.Time {
	out := make(map[string]time.Time, len(s.next))
	for name, id := range s.next {
		out[name] = s.cron.Entry(id).Schedule.Next(time.Now())
	}
	return out
}

func (s *Scheduler) fire(j Job, running *atomic.Bool) {
	// cron starts each firing in its own goroutine; the context is set before Start.
	if !running.CompareAndSwap(false, true) {
		s.log.Warn("skipping a scheduled run: the previous run of this job is still going", "job", j.Name)
		return
	}
	defer running.Store(false)
	if s.ctx.Err() != nil {
		return
	}
	start := time.Now()
	s.log.Info("scheduled run starting", "job", j.Name)
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("scheduled run panicked", "job", j.Name, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
		}
	}()
	if err := j.Run(s.ctx); err != nil {
		if s.ctx.Err() != nil {
			// The daemon is shutting down: the run was stopped, it did not break.
			s.log.Warn("scheduled run stopped by shutdown", "job", j.Name, "error", err, "duration", time.Since(start).Round(time.Millisecond).String())
			return
		}
		s.log.Error("scheduled run failed", "job", j.Name, "error", err, "duration", time.Since(start).Round(time.Millisecond).String())
		return
	}
	s.log.Info("scheduled run finished", "job", j.Name, "duration", time.Since(start).Round(time.Millisecond).String())
}

// Run starts the schedules and blocks until ctx is cancelled, then cancels the
// running jobs and waits for them. It can be called once.
func (s *Scheduler) Run(ctx context.Context) error {
	if !s.started.CompareAndSwap(false, true) {
		return errors.New("the scheduler was already started")
	}
	jobCtx, cancelJobs := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelJobs()
	s.ctx = jobCtx

	s.cron.Start()
	<-ctx.Done()
	s.log.Info("shutting down: cancelling running jobs and waiting for them")
	cancelJobs()
	<-s.cron.Stop().Done() // no new firings; done when the running jobs have returned
	return nil
}
