package httpsec

import (
	"context"
	"errors"
	"net/http"
)

// StatusClientClosed is the status of a request its client cancelled before the answer (nginx's 499, outside the
// HTTP standard). Nobody reads it: it only keeps the request log from counting a closed tab as a server error.
const StatusClientClosed = 499

// ClientGone reports whether err is the client's cancellation of the request: ctx, the request's context or one made
// from it, was cancelled (a closed connection, an aborted fetch) and err is that cancellation. A deadline that passed,
// and any other failure that happens to come after the client left, are not: they stay server errors.
func ClientGone(ctx context.Context, err error) bool {
	return errors.Is(ctx.Err(), context.Canceled) && errors.Is(err, context.Canceled)
}

// WriteClientClosed answers a cancelled request: 499 with no body.
func WriteClientClosed(w http.ResponseWriter) {
	w.WriteHeader(StatusClientClosed)
}
