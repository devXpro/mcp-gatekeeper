package mcpguard

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/devXpro/mcp-gatekeeper/httpsec"
	"github.com/devXpro/mcp-gatekeeper/internal/testlog"
)

// A request its client cancelled is no server error: it is logged at debug and answered 499 with no body. A deadline
// that passed, and every other failure, stays a logged 500.
func TestServerErrorClientCancelled(t *testing.T) {
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	late, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()

	for _, tc := range []struct {
		name   string
		ctx    context.Context
		err    error
		status int
		level  slog.Level
	}{
		{"cancelled", cancelled, context.Canceled, httpsec.StatusClientClosed, slog.LevelDebug},
		{"deadline", late, context.DeadlineExceeded, http.StatusInternalServerError, slog.LevelError},
		// The client went away, but the failure is another one (a store that broke at that moment): still a 500.
		{"cancelled, other failure", cancelled, errors.New("store down"), http.StatusInternalServerError, slog.LevelError},
		{"store failure", t.Context(), errors.New("store down"), http.StatusInternalServerError, slog.LevelError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log, rec := testlog.New()
			g := &Guard{log: log}
			w := httptest.NewRecorder()
			r := httptest.NewRequestWithContext(tc.ctx, http.MethodPost, "/x", nil)
			g.internal(w, r, "res_a", "look up the person", tc.err)
			assert.Equal(t, tc.status, w.Code)
			records := rec.Records()
			require.Len(t, records, 1)
			assert.Equal(t, tc.level, records[0].Level)
			assert.Contains(t, records[0].Message, "mcpguard: ")
			if tc.status == httpsec.StatusClientClosed {
				assert.Empty(t, w.Body.Bytes())
			} else {
				assert.NotEmpty(t, w.Body.Bytes())
			}
		})
	}
}
