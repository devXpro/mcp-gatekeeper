package httpsec

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestClientGone(t *testing.T) {
	live := t.Context()
	assert.False(t, ClientGone(live))

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	assert.True(t, ClientGone(cancelled))
	// A context made from a cancelled request's (a handler's own timeout) is cancelled too.
	derived, stop := context.WithTimeout(cancelled, time.Minute)
	defer stop()
	assert.True(t, ClientGone(derived))

	// A deadline that passed is the server's failure, not the client's.
	late, stopLate := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stopLate()
	assert.False(t, ClientGone(late))
}
