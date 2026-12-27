package httpsec

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestClientGone(t *testing.T) {
	live := t.Context()
	assert.False(t, ClientGone(live, context.Canceled))

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	assert.True(t, ClientGone(cancelled, context.Canceled))
	// The store's own wrapping of the cancellation counts too.
	assert.True(t, ClientGone(cancelled, fmt.Errorf("find account: %w", context.Canceled)))
	// A context made from a cancelled request's (a handler's own timeout) is cancelled too.
	derived, stop := context.WithTimeout(cancelled, time.Minute)
	defer stop()
	assert.True(t, ClientGone(derived, context.Canceled))

	// The client left, but the failure is another one: a server error.
	assert.False(t, ClientGone(cancelled, errors.New("store down")))
	assert.False(t, ClientGone(cancelled, nil))

	// A deadline that passed is the server's failure, not the client's.
	late, stopLate := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stopLate()
	assert.False(t, ClientGone(late, context.DeadlineExceeded))
	assert.False(t, ClientGone(late, context.Canceled))
}
