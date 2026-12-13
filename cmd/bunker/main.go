// Command bunker backs up and restores databases.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	_ "time/tzdata" // schedule timezones must work on hosts and images without tzdata

	"github.com/YOUR_ORG/bunker/internal/cli"
)

func main() {
	registerBackends()
	// Ctrl-C and SIGTERM cancel the context, which kills any child pg_dump and
	// removes partial objects (rule 11).
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// After the first signal restore the default behaviour, so a second Ctrl-C
	// can force-quit a hung cleanup.
	go func() { <-ctx.Done(); stop() }()
	code := cli.ExecuteContext(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
