package httpsec

import (
	"context"
	"errors"
	"net/http"
)

// StatusClientClosed is the status of a request its client cancelled before the answer (nginx's 499, outside the
// HTTP standard). Nobody reads it: it only keeps the request log from counting a closed tab as a server error.
const StatusClientClosed = 499

// ClientGone reports whether ctx, a request's context or one made from it, ended because the client cancelled the
// request (closed the connection, aborted the fetch). A deadline that passed is not a cancellation: it stays a server
// error.
func ClientGone(ctx context.Context) bool {
	return errors.Is(ctx.Err(), context.Canceled)
}

// WriteClientClosed answers a cancelled request: 499 with no body.
func WriteClientClosed(w http.ResponseWriter) {
	w.WriteHeader(StatusClientClosed)
}
