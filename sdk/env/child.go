package env

import (
	"os"
	"slices"
	"strings"
)

// Variables between the Worker and the connector; the wrapped tools read none
// of them.
var (
	connectorPrefixes = []string{"WORKER_", "OASM_", "INPUT_"}
	connectorVars     = []string{"EXECUTION_ID", "JOB_ID", "TOOL", "TRACE_ID"}
)

// Child returns the environment for a tool the connector starts: the process
// environment (PATH, HOME, proxy variables, the tool's own settings) without
// the variables meant for the connector itself. Assign it to exec.Cmd.Env.
func Child() []string {
	return slices.DeleteFunc(os.Environ(), func(kv string) bool {
		key, _, _ := strings.Cut(kv, "=")
		return slices.Contains(connectorVars, key) ||
			slices.ContainsFunc(connectorPrefixes, func(p string) bool { return strings.HasPrefix(key, p) })
	})
}
