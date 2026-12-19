package main

import (
	"log"

	"github.com/oasm-platform/oasm-connectors/sdk/runtime"
)

func main() {
	if err := disableDumping(); err != nil {
		log.Printf("screenshot: could not make the adapter non-dumpable, obscura can read its environment: %v", err)
	}
	runtime.Main("screenshot", Adapter{})
}
