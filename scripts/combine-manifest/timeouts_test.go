package main

import (
	"os"
	"path/filepath"
	"testing"
)

// workerConnectTimeoutSeconds mirrors ConnectorConnectTimeout (5 min) in the
// open-asm worker (worker/internal/execution/timeouts.go). The worker's
// ValidateConnectorTimeouts refuses a job whose timeoutSeconds is not above
// it, so such a connector fails every job at submit.
const workerConnectTimeoutSeconds = 300

func TestEveryManifestTimeoutExceedsWorkerConnectTimeout(t *testing.T) {
	root := os.Getenv("OASM_CONNECTORS_ROOT")
	if root == "" {
		root = filepath.Join("..", "..")
	}
	paths, err := discoverManifests(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatalf("no manifests under %s", root)
	}
	for _, p := range paths {
		m, err := loadManifest(p)
		if err != nil {
			t.Fatal(err)
		}
		v, ok := m.ResourceDefaults["timeoutSeconds"]
		if !ok {
			continue
		}
		secs, ok := v.(int)
		if !ok {
			t.Errorf("%s: timeoutSeconds = %v (%T), want an integer", m.Slug, v, v)
			continue
		}
		if secs <= workerConnectTimeoutSeconds {
			t.Errorf("%s: timeoutSeconds = %d, must be > %d (the worker's connector connect timeout)", m.Slug, secs, workerConnectTimeoutSeconds)
		}
	}
}
