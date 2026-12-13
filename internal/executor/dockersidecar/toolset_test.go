package dockersidecar

import (
	"testing"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/executor"
)

func TestToolsetImage(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ override, tag, want string }{
		{"", "lts", "mysql:lts"},
		{"", "8.4", "mysql:8.4"},
		{"registry.local/db", "8.4", "registry.local/db:8.4"},
	} {
		e, err := New(config.Executor{Container: "db", Image: tt.override})
		if err != nil {
			t.Fatal(err)
		}
		bound := e.ForToolset(executor.Toolset{Image: "mysql", Tag: tt.tag}).(*Executor)
		if got := bound.image(); got != tt.want {
			t.Errorf("image() = %q, want %q", got, tt.want)
		}
		if e.image() != "postgres:latest" && tt.override == "" {
			t.Errorf("the receiver changed to %q", e.image())
		}
	}
}
