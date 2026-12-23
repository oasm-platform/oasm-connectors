package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/oasm-platform/oasm-connectors/sdk/runtime"
)

func main() {
	session := sessionMode(os.Getenv)
	prefix := "screenshot:"
	if session {
		prefix = "obscura session:"
	}
	if err := disableDumping(); err != nil {
		log.Printf("%s could not make the adapter non-dumpable, obscura can read its environment: %v", prefix, err)
	}
	if w := sweepWarning(os.Getpid(), fileExists); w != "" {
		log.Printf("%s %s", prefix, w)
	}
	if session {
		// The kernel drops signals to PID 1 that have no handler, so without
		// this the worker's SIGTERM would be ignored until its SIGKILL.
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		err := runSession(ctx, sessionEnv(os.Environ()))
		stop()
		if err != nil {
			log.Print(err)
		}
		os.Exit(sessionExitCode(err))
	}
	runtime.Main("screenshot", Adapter{})
}
