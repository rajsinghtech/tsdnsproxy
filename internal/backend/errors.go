package backend

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
)

// Upstream error reasons reported by ErrorReason.
const (
	ReasonTimeout            = "timeout"
	ReasonNetworkUnreachable = "network_unreachable"
	ReasonConnectionRefused  = "connection_refused"
	ReasonDialError          = "dial_error"
	ReasonEOF                = "eof"
	ReasonBadResponse        = "bad_response"
	ReasonOther              = "other"

	// ReasonServfail and ReasonRefused mark error replies that
	// Options.RCodeFailover skipped.
	ReasonServfail = "servfail"
	ReasonRefused  = "refused"
)

// ErrBadResponse marks an upstream reply that is too short, has a bad
// length, or does not answer the query that was sent.
var ErrBadResponse = errors.New("bad upstream response")

var errNilConn = errors.New("nil connection")

// DialError is a failure to open a connection to an upstream.
type DialError struct {
	Network string
	Address string
	Err     error
}

func (e *DialError) Error() string {
	return fmt.Sprintf("dial %s %s: %v", e.Network, e.Address, e.Err)
}

func (e *DialError) Unwrap() error { return e.Err }

// ErrorReason classifies an upstream failure into a short, fixed label.
// A joined UDP and TCP failure is classified by the most specific cause in
// either attempt: a refused or unreachable destination beats a timeout,
// which beats EOF, a bad response, and a generic dial failure.
func ErrorReason(err error) string {
	switch {
	case err == nil:
		return ReasonOther
	case errors.Is(err, syscall.ECONNREFUSED):
		return ReasonConnectionRefused
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return ReasonNetworkUnreachable
	case isTimeoutErr(err):
		return ReasonTimeout
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return ReasonEOF
	case errors.Is(err, ErrBadResponse):
		return ReasonBadResponse
	case isDialErr(err):
		return ReasonDialError
	default:
		return ReasonOther
	}
}

func isTimeoutErr(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	found := false
	walkErrors(err, func(e error) bool {
		var ne net.Error
		if errors.As(e, &ne) && ne.Timeout() {
			found = true
		}
		return found
	})
	return found
}

func isDialErr(err error) bool {
	var de *DialError
	if errors.As(err, &de) {
		return true
	}
	var oe *net.OpError
	return errors.As(err, &oe) && oe.Op == "dial"
}

// walkErrors calls fn on err and each error it wraps, through joined
// errors, until fn returns true.
func walkErrors(err error, fn func(error) bool) bool {
	if err == nil {
		return false
	}
	if fn(err) {
		return true
	}
	switch u := err.(type) { //nolint:errorlint // walking the wrap chain by hand
	case interface{ Unwrap() []error }:
		for _, e := range u.Unwrap() {
			if walkErrors(e, fn) {
				return true
			}
		}
	case interface{ Unwrap() error }:
		return walkErrors(u.Unwrap(), fn)
	}
	return false
}
