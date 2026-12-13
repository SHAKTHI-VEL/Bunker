// Package retention decides which backups of one database to keep. It only
// plans: deleting is done by the caller. Safety rules, in order of priority:
//
//   - Only good backups (valid manifest, matching object, valid signature when
//     signing is on) are ever candidates for deletion. Anything else is kept and
//     reported, because it may be the last copy of something recoverable.
//   - The newest good backup is never deleted, whatever the policy says.
//   - A backup is kept if any rule keeps it (the union of the rules).
//   - A backup whose date is missing or in the future is not good either.
//   - A policy with no rules is an error, so an empty config can never mean "delete everything".
package retention

import (
	"errors"
	"fmt"
	"sort"
	"time"
)

// ClockSkew is how far into the future a backup's date may be before it is distrusted.
const ClockSkew = 5 * time.Minute

// Policy is what to keep. Zero fields are off.
type Policy struct {
	KeepLast   int           // the newest N good backups
	KeepWithin time.Duration // good backups younger than this
}

// IsZero reports whether no rule is set.
func (p Policy) IsZero() bool { return p.KeepLast <= 0 && p.KeepWithin <= 0 }

// Backup is one stored backup of a single database.
type Backup struct {
	Key       string
	CreatedAt time.Time
	// Good is true only for a backup that verified well enough to count: callers
	// must not set it for a missing, invalid or mismatching manifest.
	Good bool
	// Why says why a backup is not Good, for the report.
	Why string
}

// Decision is the plan for one backup.
type Decision struct {
	Key       string
	CreatedAt time.Time
	Delete    bool
	Reason    string
}

// Plan returns one decision per backup, newest first. It never marks the newest
// good backup, or any backup that is not good, for deletion.
func Plan(backups []Backup, p Policy, now time.Time) ([]Decision, error) {
	if p.IsZero() {
		return nil, errors.New("no retention rule is set: set keep_last or keep_within (a policy that keeps nothing is refused)")
	}
	if p.KeepLast < 0 || p.KeepWithin < 0 {
		return nil, errors.New("retention rules must not be negative")
	}
	seen := make(map[string]bool, len(backups))
	for _, b := range backups {
		if seen[b.Key] {
			return nil, fmt.Errorf("the backup %q is listed twice: refusing to plan on an inconsistent listing", b.Key)
		}
		seen[b.Key] = true
	}
	all := append([]Backup(nil), backups...)
	// A date that is missing or in the future cannot be trusted, and a forged one would
	// otherwise become "the newest good backup" and push every real backup out.
	for i := range all {
		switch {
		case !all[i].Good:
		case all[i].CreatedAt.IsZero():
			all[i].Good, all[i].Why = false, "created_at is missing"
		case all[i].CreatedAt.After(now.Add(ClockSkew)):
			all[i].Good, all[i].Why = false, "created_at is in the future"
		}
	}
	sort.SliceStable(all, func(i, j int) bool {
		if !all[i].CreatedAt.Equal(all[j].CreatedAt) {
			return all[i].CreatedAt.After(all[j].CreatedAt)
		}
		return all[i].Key > all[j].Key
	})
	out := make([]Decision, 0, len(all))
	goodSeen := 0
	for _, b := range all {
		d := Decision{Key: b.Key, CreatedAt: b.CreatedAt}
		switch {
		case !b.Good:
			d.Reason = "kept, not counted: " + b.Why
		case goodSeen == 0:
			goodSeen++
			d.Reason = "kept: the newest good backup is never deleted"
		default:
			goodSeen++
			switch {
			case p.KeepLast > 0 && goodSeen <= p.KeepLast:
				d.Reason = fmt.Sprintf("kept: one of the newest %d (keep_last)", p.KeepLast)
			case p.KeepWithin > 0 && now.Sub(b.CreatedAt) <= p.KeepWithin:
				d.Reason = fmt.Sprintf("kept: newer than %s (keep_within)", p.KeepWithin)
			default:
				d.Delete = true
				d.Reason = "outside every retention rule"
			}
		}
		out = append(out, d)
	}
	return out, nil
}
