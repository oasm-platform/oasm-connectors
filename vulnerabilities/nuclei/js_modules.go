package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"runtime"
	"strconv"
	"strings"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/goja_nodejs/require"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/gojs"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/libs/oracle"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/libs/postgres"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/utils/pgwrap"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
)

// Replacements for javascript modules that are broken in nuclei v3.11.1. The
// last registration of a name wins, and nuclei registers its own in init
// functions of packages this one imports, so these run after them.
func init() {
	require.RegisterNativeModule("nuclei/postgres", func(_ *goja.Runtime, module *goja.Object) {
		_ = module.Get("exports").(*goja.Object).Set("PGClient", gojs.GetClassConstructor(&pgClient{}))
	})
	require.RegisterNativeModule("nuclei/oracle", func(_ *goja.Runtime, module *goja.Object) {
		exports := module.Get("exports").(*goja.Object)
		_ = exports.Set("OracleClient", gojs.GetClassConstructor(&oracleClient{}))
		_ = exports.Set("IsOracleResponse", gojs.GetClassConstructor(&oracle.IsOracleResponse{}))
		_ = exports.Set("IsOracle", new(oracleClient).IsOracle)
	})
}

// pgClient is nuclei's client with a working ExecuteQuery: v3.11.1 sends its
// internal executionId to the server as a connection parameter, and the server
// refuses it. Drop this once a release has buildPostgresDSN (on nuclei's dev).
type pgClient struct{ postgres.PGClient }

func (c *pgClient) ExecuteQuery(ctx context.Context, host string, port int, username, password, dbName, query string) (*jsutils.SQLResult, error) {
	ok, err := c.IsPostgres(ctx, host, port)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("not a postgres service")
	}
	executionID, _ := ctx.Value("executionId").(string)
	if !protocolstate.IsHostAllowed(executionID, host) {
		return nil, protocolstate.ErrHostDenied.Msgf(host)
	}

	dsn := fmt.Sprintf("postgres://%s@%s/%s?sslmode=disable", url.UserPassword(username, password),
		net.JoinHostPort(host, strconv.Itoa(port)), url.PathEscape(dbName))
	db, err := pgwrap.OpenDB(ctx, executionID, dsn)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	return jsutils.UnmarshalSQLRows(rows)
}

// oracleClient is nuclei's client with an IsOracle that survives versions
// fingerprintx v1.1.15 cannot format (18c and later, or none): its parseInfo
// then indexes out of range. The baked templates also call IsOracle on the
// module itself, which nuclei does not export.
type oracleClient struct{ oracle.OracleClient }

func (c *oracleClient) IsOracle(ctx context.Context, host string, port int) (resp oracle.IsOracleResponse, err error) {
	defer func() {
		if r := recover(); r != nil {
			var indexErr runtime.Error
			if cause, ok := r.(error); !ok || !errors.As(cause, &indexErr) || !strings.Contains(indexErr.Error(), "index out of range") {
				panic(r)
			}
			// parseInfo only runs on a reply already recognised as Oracle's, so
			// just the version is unknown.
			resp, err = oracle.IsOracleResponse{IsOracle: true}, nil
		}
	}()
	return c.OracleClient.IsOracle(ctx, host, port)
}
