package people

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

// A request its client cancelled is no server error: fail logs it at debug and answers 499 with no body. A deadline
// that passed, and every other unclassified error, stays a logged 500.
func TestFailClientCancelled(t *testing.T) {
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
			s := &Service{log: log}
			w := httptest.NewRecorder()
			r := httptest.NewRequestWithContext(tc.ctx, http.MethodGet, "/api/account", nil)
			s.fail(w, r, tc.err)
			assert.Equal(t, tc.status, w.Code)
			records := rec.Records()
			require.Len(t, records, 1)
			assert.Equal(t, tc.level, records[0].Level)
			if tc.status == httpsec.StatusClientClosed {
				assert.Empty(t, w.Body.Bytes())
			} else {
				assert.JSONEq(t, `{"error":"internal","message":"internal error"}`, w.Body.String())
			}
		})
	}

	// A classified error is answered as itself, cancelled or not.
	log, rec := testlog.New()
	w := httptest.NewRecorder()
	(&Service{log: log}).fail(w, httptest.NewRequestWithContext(cancelled, http.MethodGet, "/api/account", nil), ErrSelf)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Empty(t, rec.Records())
}
