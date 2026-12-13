// Package registry is a small thread-safe name-to-factory map. Backends
// register themselves from cmd/bunker so the CLI never imports concrete
// implementations.
package registry

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
)

// Registry maps names to items of type T, usually factory functions.
type Registry[T any] struct {
	kind  string
	mu    sync.RWMutex
	items map[string]T
}

// New creates an empty registry. kind names what is registered (for example
// "database type") and appears in error messages.
func New[T any](kind string) *Registry[T] {
	return &Registry[T]{kind: kind, items: map[string]T{}}
}

// Register adds item under name. Like database/sql.Register it panics on an
// empty name, a nil item or a duplicate, because those are programming errors
// found at startup.
func (r *Registry[T]) Register(name string, item T) {
	if name == "" {
		panic(fmt.Sprintf("registry: %s registered with an empty name", r.kind))
	}
	if isNil(item) {
		panic(fmt.Sprintf("registry: %s %q registered with a nil value", r.kind, name))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.items[name]; dup {
		panic(fmt.Sprintf("registry: %s %q registered twice", r.kind, name))
	}
	r.items[name] = item
}

// Get returns the item registered under name. The error lists the available
// names.
func (r *Registry[T]) Get(name string) (T, error) {
	r.mu.RLock()
	item, ok := r.items[name]
	r.mu.RUnlock()
	if ok {
		return item, nil
	}
	var zero T
	avail := "none registered"
	if names := r.Names(); len(names) > 0 {
		avail = "available: " + strings.Join(names, ", ")
	}
	return zero, fmt.Errorf("unknown %s %q (%s)", r.kind, name, avail)
}

// Names returns the registered names in sorted order.
func (r *Registry[T]) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Sorted(maps.Keys(r.items))
}

func isNil(v any) bool {
	rv := reflect.ValueOf(v)
	if !rv.IsValid() {
		return true
	}
	switch rv.Kind() {
	case reflect.Func, reflect.Map, reflect.Pointer, reflect.Interface, reflect.Slice, reflect.Chan:
		return rv.IsNil()
	default:
		return false
	}
}
