package cli

import (
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/YOUR_ORG/bunker/internal/compress"
	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/executor"
	"github.com/YOUR_ORG/bunker/internal/storage"
)

// deps is everything the commands reach out to, so tests can replace it. The
// defaults use the registries that cmd/bunker fills in.
type deps struct {
	NewExecutor func(cfg config.Executor) (executor.Executor, error)
	NewDatabase func(name string, cfg config.Database, e executor.Executor) (database.Database, error)
	NewStorage  func(name string, cfg config.Storage) (storage.Storage, error)
	Compressor  func(name string) (compress.Compressor, error)
	Compressors func() map[string]compress.Compressor
	Now         func() time.Time
	Getenv      func(string) string // reads the webhook URL variable; nil means os.Getenv
}

func defaultDeps() deps {
	return deps{
		NewExecutor: executor.New,
		NewDatabase: database.New,
		NewStorage:  storage.New,
		Compressor:  compress.Get,
		Compressors: func() map[string]compress.Compressor {
			m := map[string]compress.Compressor{}
			for _, n := range compress.Names() {
				if c, err := compress.Get(n); err == nil {
					m[n] = c
				}
			}
			return m
		},
		Now:    time.Now,
		Getenv: os.Getenv,
	}
}

// pick chooses a configured name: the flag, else the default, else the only
// one configured. Anything else is a usage error listing the choices.
func pick[T any](kind, flag, def string, configured map[string]T) (string, error) {
	name := flag
	if name == "" {
		name = def
	}
	if name == "" && len(configured) == 1 {
		for k := range configured {
			name = k
		}
	}
	names := make([]string, 0, len(configured))
	for k := range configured {
		names = append(names, k)
	}
	sort.Strings(names)
	if name == "" {
		return "", &usageError{err: fmt.Errorf("choose a %s with --%s: configured %ss are %s", kind, kind, kind, listOrNone(names))}
	}
	if _, ok := configured[name]; !ok {
		return "", &usageError{err: fmt.Errorf("unknown %s %q: configured %ss are %s", kind, name, kind, listOrNone(names))}
	}
	return name, nil
}

func listOrNone(names []string) string {
	if len(names) == 0 {
		return "(none: add one to the config file)"
	}
	return strings.Join(slices.Clone(names), ", ")
}
