package registry

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

type fn func() string

func TestRegisterPanics(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		do   func(r *Registry[fn])
		want string
	}{
		{name: "empty name", do: func(r *Registry[fn]) { r.Register("", func() string { return "" }) }, want: "empty name"},
		{name: "nil func", do: func(r *Registry[fn]) { r.Register("a", nil) }, want: "nil value"},
		{name: "duplicate", do: func(r *Registry[fn]) {
			r.Register("a", func() string { return "" })
			r.Register("a", func() string { return "" })
		}, want: "registered twice"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				got := fmt.Sprint(recover())
				if !strings.Contains(got, tt.want) {
					t.Errorf("panic = %q, want it to contain %q", got, tt.want)
				}
			}()
			tt.do(New[fn]("thing"))
			t.Error("expected a panic")
		})
	}
}

func TestRegisterNilInterface(t *testing.T) {
	t.Parallel()

	defer func() {
		if recover() == nil {
			t.Error("a nil interface value should panic")
		}
	}()
	New[fmt.Stringer]("thing").Register("a", nil)
}

func TestGet(t *testing.T) {
	t.Parallel()

	r := New[fn]("widget")
	if _, err := r.Get("x"); err == nil || !strings.Contains(err.Error(), "none registered") {
		t.Errorf("empty registry err = %v", err)
	}
	r.Register("b", func() string { return "B" })
	r.Register("a", func() string { return "A" })

	got, err := r.Get("b")
	if err != nil || got() != "B" {
		t.Fatalf("Get(b) = %v, %v", got, err)
	}
	_, err = r.Get("nope")
	if err == nil || !strings.Contains(err.Error(), `unknown widget "nope" (available: a, b)`) {
		t.Errorf("err = %v, want unknown widget listing a, b", err)
	}
	if names := r.Names(); len(names) != 2 || names[0] != "a" || names[1] != "b" {
		t.Errorf("Names() = %v, want sorted [a b]", names)
	}
}

func TestConcurrentUse(t *testing.T) {
	t.Parallel()

	r := New[fn]("widget")
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.Register(fmt.Sprintf("w%d", i), func() string { return "" })
			_, _ = r.Get("w0")
			_ = r.Names()
		}()
	}
	wg.Wait()
	if n := len(r.Names()); n != 20 {
		t.Errorf("registered %d, want 20", n)
	}
}

func TestConcurrentDuplicate(t *testing.T) {
	t.Parallel()

	r := New[fn]("widget")
	var wg sync.WaitGroup
	var mu sync.Mutex
	panics := 0
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if recover() != nil {
					mu.Lock()
					panics++
					mu.Unlock()
				}
			}()
			r.Register("same", func() string { return "" })
		}()
	}
	wg.Wait()
	if panics != 9 {
		t.Errorf("%d goroutines panicked, want exactly 9 (one wins)", panics)
	}
}
