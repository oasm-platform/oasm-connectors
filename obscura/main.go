package main

import (
	"log"
	"os"

	"github.com/oasm-platform/oasm-connectors/sdk/runtime"
)

func main() {
	if err := disableDumping(); err != nil {
		log.Printf("screenshot: could not make the adapter non-dumpable, obscura can read its environment: %v", err)
	}
	if w := sweepWarning(os.Getpid(), fileExists); w != "" {
		log.Printf("screenshot: %s", w)
	}
	runtime.Main("screenshot", Adapter{})
}
