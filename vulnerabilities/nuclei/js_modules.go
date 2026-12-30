package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/goja_nodejs/require"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/gojs"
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
