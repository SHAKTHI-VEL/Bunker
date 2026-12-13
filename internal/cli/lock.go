package cli

import (
	"errors"
	"fmt"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/lock"
)

// acquireLock takes the cross-process lock called name, without waiting. A lock held
// by another bunker process is *lock.HeldError, which exits with code 4.
func acquireLock(cfg *config.Config, name, holder string) (*lock.Lock, error) {
	l, err := lock.Acquire(cfg.LockDir, name, holder)
	if err != nil {
		var held *lock.HeldError
		if errors.As(err, &held) {
			return nil, err
		}
		return nil, fmt.Errorf("taking the %q lock: %w\nset lock_dir in the config to a private, writable, absolute directory on a local disk", name, err)
	}
	return l, nil
}

// dbLockName is the lock shared by every run that backs up or restores database db.
func dbLockName(db string) string { return "db-" + db }
