package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"

	"github.com/coder/websocket"
)

// cdpConn is a minimal CDP client: one websocket, request/response by id.
// Events are dropped, except by waitLoad. Calls are sequential, so one reader
// at a time is enough.
type cdpConn struct {
	ws     *websocket.Conn
	mu     sync.Mutex
	nextID int
}

// cdpError is an error reply from obscura, e.g. a failed Page.navigate.
type cdpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *cdpError) Error() string { return e.Message }

// transportError is a failed websocket read or write: the browser closed the
// connection, died, or the call's context ended.
type transportError struct{ err error }

func (e *transportError) Error() string { return e.err.Error() }
func (e *transportError) Unwrap() error { return e.err }

func dialCDP(ctx context.Context, addr, path, token string) (*cdpConn, error) {
	ws, _, err := websocket.Dial(ctx, "ws://"+addr+path, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + token}},
	})
	if err != nil {
		return nil, err
	}
	// A 1920x1080 JPEG is well under 4 MiB; base64 and the envelope add a third.
	ws.SetReadLimit(16 << 20)
	return &cdpConn{ws: ws}, nil
}

func (c *cdpConn) close() { _ = c.ws.CloseNow() }

// call sends one command (on a target session when sessionID is set) and
// decodes its result into out. A CDP error reply is returned as *cdpError.
func (c *cdpConn) call(ctx context.Context, sessionID, method string, params, out any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nextID++
	id := c.nextID
	msg := map[string]any{"id": id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	if sessionID != "" {
		msg["sessionId"] = sessionID
	}
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if err := c.ws.Write(ctx, websocket.MessageText, raw); err != nil {
		return &transportError{fmt.Errorf("%s: %w", method, err)}
	}
	for {
		_, data, err := c.ws.Read(ctx)
		if err != nil {
			return &transportError{fmt.Errorf("%s: %w", method, err)}
		}
		var reply struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *cdpError       `json:"error"`
		}
		if err := json.Unmarshal(data, &reply); err != nil {
			return fmt.Errorf("%s: %w", method, err)
		}
		if reply.ID != id {
			continue // an event, or a late reply to an abandoned call
		}
		if reply.Error != nil {
			return reply.Error
		}
		if out == nil {
			return nil
		}
		return json.Unmarshal(reply.Result, out)
	}
}

// errNotLoaded: the document committed but the page never loaded, usually
// because it hit obscura's navigation deadline. The reason is not reported:
// Page.navigate had already been answered.
var errNotLoaded = errors.New("page stopped loading before its load event")

// waitLoad reads events until the navigation Page.navigate just answered for
// ends: nil once the page's load event has fired, errNotLoaded when the main
// frame stops loading without it. Call it right after Page.navigate, as every
// other call drops the events it reads.
func (c *cdpConn) waitLoad(ctx context.Context, sessionID, frameID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		_, data, err := c.ws.Read(ctx)
		if err != nil {
			return &transportError{fmt.Errorf("waiting for load: %w", err)}
		}
		var ev struct {
			Method    string `json:"method"`
			SessionID string `json:"sessionId"`
			Params    struct {
				FrameID string `json:"frameId"`
			} `json:"params"`
		}
		if err := json.Unmarshal(data, &ev); err != nil {
			return fmt.Errorf("waiting for load: %w", err)
		}
		if ev.SessionID != sessionID {
			continue
		}
		switch {
		case ev.Method == "Page.loadEventFired":
			return nil
		case ev.Method == "Page.frameStoppedLoading" && ev.Params.FrameID == frameID:
			return errNotLoaded
		}
	}
}

// readyInfo is what `obscura serve --ready-file` writes once it listens.
type readyInfo struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	WebsocketPath string `json:"websocket_path"`
}

func (r readyInfo) addr() string { return r.Host + ":" + strconv.Itoa(r.Port) }

func parseReady(raw []byte) (readyInfo, error) {
	var r readyInfo
	if err := json.Unmarshal(raw, &r); err != nil {
		return r, err
	}
	if r.Host == "" || r.Port == 0 || r.WebsocketPath == "" {
		return r, errors.New("incomplete ready file")
	}
	return r, nil
}
