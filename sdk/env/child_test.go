package env

import (
	"slices"
	"testing"
)

func TestChildDropsConnectorVariables(t *testing.T) {
	kept := []string{"PATH", "HOME", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "SSL_CERT_FILE", "WPSCAN_API_TOKEN", "TOOLBOX"}
	dropped := []string{
		"WORKER_TOKEN", "WORKER_GRPC_ADDR", "WORKER_TLS_KEY", "OASM_CONFIG", "OASM_DNS_RESOLVERS",
		"INPUT_TARGET", "INPUT_TOKEN", "EXECUTION_ID", "JOB_ID", "TOOL", "TRACE_ID",
	}
	for _, k := range slices.Concat(kept, dropped) {
		t.Setenv(k, "v=1")
	}
	got := Child()
	for _, k := range kept {
		if !slices.Contains(got, k+"=v=1") {
			t.Errorf("%s missing from the child environment", k)
		}
	}
	for _, k := range dropped {
		if slices.Contains(got, k+"=v=1") {
			t.Errorf("%s reached the child environment", k)
		}
	}
}
