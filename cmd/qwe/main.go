// Command qwe is Quick-Web-Enum: fast, scoped web reconnaissance for
// authorized targets.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Thailee2710/Quick-Web-Enum/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	go func() {
		<-ctx.Done()
		stop() // a second Ctrl+C terminates immediately
	}()
	code := cli.Run(ctx, os.Args[1:], cli.DefaultEnv())
	stop()
	os.Exit(code)
}
