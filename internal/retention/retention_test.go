package retention

import (
	"fmt"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

func b(key string, ageHours int, good bool) Backup {
	return Backup{Key: key, CreatedAt: now.Add(-time.Duration(ageHours) * time.Hour), Good: good, Why: "no manifest"}
}

func deleted(ds []Decision) map[string]bool {
	m := map[string]bool{}
	for _, d := range ds {
		if d.Delete {
			m[d.Key] = true
		}
	}
	return m
}

func TestPlan(t *testing.T) {
	t.Parallel()

	ten := func() []Backup {
		var bs []Backup
		for i := 0; i < 10; i++ {
			bs = append(bs, b(fmt.Sprintf("k%02d", i), i*24, true)) // k00 newest, one per day
		}
		return bs
	}
	tests := []struct {
		name   string
		in     []Backup
		policy Policy
		want   []string // keys deleted
	}{
		{"keep last 3", ten(), Policy{KeepLast: 3}, []string{"k03", "k04", "k05", "k06", "k07", "k08", "k09"}},
		{"keep within 2.5 days", ten(), Policy{KeepWithin: 60 * time.Hour}, []string{"k03", "k04", "k05", "k06", "k07", "k08", "k09"}},
		{"union of both rules", ten(), Policy{KeepLast: 2, KeepWithin: 80 * time.Hour}, []string{"k04", "k05", "k06", "k07", "k08", "k09"}},
		{"keep last larger than the count", ten(), Policy{KeepLast: 50}, nil},
		{"the newest good survives a tiny window", []Backup{b("old", 24*400, true)}, Policy{KeepWithin: time.Hour}, nil},
		{"the newest good survives keep_within when all are old", []Backup{b("a", 24*400, true), b("b", 24*500, true)}, Policy{KeepWithin: time.Hour}, []string{"b"}},
		{"no good backups: nothing is deleted", []Backup{b("a", 1, false), b("b", 99999, false)}, Policy{KeepLast: 1}, nil},
		{"empty input", nil, Policy{KeepLast: 1}, nil},
		// A forged future date must not become "the newest good backup": it is distrusted and kept,
		// and the real backups are judged without it.
		{"a future-dated backup is distrusted, not trusted as newest", []Backup{b("future", -48, true), b("real0", 0, true), b("real1", 24, true), b("real2", 48, true)}, Policy{KeepLast: 2}, []string{"real2"}},
		{"slight clock skew is tolerated", []Backup{b("skewed", 0, true), b("old", 24*90, true)}, Policy{KeepLast: 1}, []string{"old"}},
		{"keep_within boundary: exactly the window is kept", []Backup{b("new", 0, true), b("edge", 10, true), b("over", 11, true)}, Policy{KeepWithin: 10 * time.Hour}, []string{"over"}},
		{"unsorted input", []Backup{b("k2", 48, true), b("k0", 0, true), b("k1", 24, true)}, Policy{KeepLast: 1}, []string{"k1", "k2"}},
		{"same timestamp is decided by key, deterministically", []Backup{b("a", 5, true), b("b", 5, true)}, Policy{KeepLast: 1}, []string{"a"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ds, err := Plan(tt.in, tt.policy, now)
			if err != nil {
				t.Fatal(err)
			}
			if len(ds) != len(tt.in) {
				t.Fatalf("%d decisions for %d backups", len(ds), len(tt.in))
			}
			got := deleted(ds)
			if len(got) != len(tt.want) {
				t.Errorf("deleted = %v, want %v", got, tt.want)
			}
			for _, k := range tt.want {
				if !got[k] {
					t.Errorf("%s was not deleted: %v", k, got)
				}
			}
			for _, d := range ds {
				if d.Reason == "" {
					t.Errorf("%s has no reason", d.Key)
				}
			}
		})
	}
}

// Backups that are not good never count towards keep_last and are never deleted:
// otherwise a run of broken backups would push the good ones out.
func TestBrokenBackupsNeverDisplaceGoodOnes(t *testing.T) {
	t.Parallel()

	in := []Backup{
		b("broken-newest", 0, false), b("broken2", 1, false),
		b("good-a", 2, true), b("good-b", 3, true), b("good-c", 4, true),
	}
	ds, err := Plan(in, Policy{KeepLast: 2}, now)
	if err != nil {
		t.Fatal(err)
	}
	got := deleted(ds)
	if len(got) != 1 || !got["good-c"] {
		t.Errorf("deleted = %v, want only good-c", got)
	}
	for _, d := range ds {
		if (d.Key == "broken-newest" || d.Key == "broken2") && d.Delete {
			t.Errorf("a broken backup was scheduled for deletion: %+v", d)
		}
	}
}

func TestNewestGoodIsNeverDeletedWhateverThePolicy(t *testing.T) {
	t.Parallel()

	for _, p := range []Policy{{KeepLast: 1}, {KeepWithin: time.Nanosecond}, {KeepLast: 1, KeepWithin: time.Nanosecond}} {
		ds, err := Plan([]Backup{b("x", 24*1000, true), b("y", 24*2000, true)}, p, now)
		if err != nil {
			t.Fatal(err)
		}
		if deleted(ds)["x"] {
			t.Errorf("policy %+v deleted the newest good backup", p)
		}
	}
}

func TestEmptyOrInvalidPolicyIsRefused(t *testing.T) {
	t.Parallel()

	for _, p := range []Policy{{}, {KeepLast: -1}, {KeepWithin: -time.Hour}} {
		if ds, err := Plan([]Backup{b("a", 1, true), b("b", 2, true)}, p, now); err == nil {
			t.Errorf("policy %+v accepted, plan %v", p, ds)
		}
	}
	if !(Policy{}).IsZero() || (Policy{KeepLast: 1}).IsZero() || (Policy{KeepWithin: 1}).IsZero() {
		t.Error("IsZero is wrong")
	}
}

func TestUntrustworthyDatesAreNeverDeletedOrCounted(t *testing.T) {
	t.Parallel()

	missing := Backup{Key: "zero", Good: true} // CreatedAt is the zero time
	future := b("future", -24*365, true)
	in := []Backup{missing, future, b("a", 0, true), b("b", 24, true), b("c", 48, true)}
	ds, err := Plan(in, Policy{KeepLast: 1}, now)
	if err != nil {
		t.Fatal(err)
	}
	got := deleted(ds)
	if len(got) != 2 || !got["b"] || !got["c"] || got["zero"] || got["future"] {
		t.Errorf("deleted = %v, want only b and c", got)
	}
}

func TestDuplicateKeysAreRefused(t *testing.T) {
	t.Parallel()

	if ds, err := Plan([]Backup{b("a", 1, true), b("a", 1, true), b("b", 2, true)}, Policy{KeepLast: 1}, now); err == nil {
		t.Errorf("plan on a listing with a duplicate: %v", ds)
	}
}
