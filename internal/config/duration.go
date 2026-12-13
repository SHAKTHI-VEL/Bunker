package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ParseDuration parses a duration such as "36h", "30d" or "2w". It extends
// time.ParseDuration with day and week suffixes. The result must be positive.
func ParseDuration(s string) (time.Duration, error) {
	var d time.Duration
	switch {
	case strings.HasSuffix(s, "d"), strings.HasSuffix(s, "w"):
		n, err := strconv.Atoi(s[:len(s)-1])
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q: use a number followed by h, d or w", s)
		}
		unit := 24 * time.Hour
		if strings.HasSuffix(s, "w") {
			unit = 7 * 24 * time.Hour
		}
		d = time.Duration(n) * unit
	default:
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("invalid duration %q: use a number followed by h, d or w", s)
		}
	}
	if d <= 0 {
		return 0, fmt.Errorf("invalid duration %q: must be greater than zero", s)
	}
	return d, nil
}

// KeepWithinDuration returns the parsed keep_within value, or zero if unset.
func (r Retention) KeepWithinDuration() (time.Duration, error) {
	if r.KeepWithin == "" {
		return 0, nil
	}
	return ParseDuration(r.KeepWithin)
}
