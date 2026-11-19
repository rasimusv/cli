package webproxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// Error stages. Errors surfaced by this package carry a stage so callers can
// distinguish link validation, discovery, TLS/network, unsupported profile,
// session creation, protocol violation, carrier failure and cleanup failures.
// Error messages must never include the URL query (it contains the derived
// capability), bridge HTML, carrier bodies, bearer tokens or secrets.
type stage string

const (
	stageLink       stage = "link validation"
	stageDiscovery  stage = "discovery"
	stageNetwork    stage = "network"
	stageProfile    stage = "unsupported profile"
	stageSession    stage = "session creation"
	stageProtocol   stage = "protocol violation"
	stageCarrier    stage = "carrier failure"
	stageClosed     stage = "closed"
	stageContextual stage = "canceled"
)

// stagedError is a sanitized transport error.
type stagedError struct {
	stage  stage
	detail string
	// err is the (already sanitized) wrapped cause, if any.
	err error
}

func (e *stagedError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("webproxy %s: %s", e.stage, e.detail)
	}
	return fmt.Sprintf("webproxy %s: %s: %v", e.stage, e.detail, e.err)
}

func (e *stagedError) Unwrap() error { return e.err }

// Stage returns the failure stage of err, or "" for foreign errors.
func Stage(err error) stage {
	var se *stagedError
	if errors.As(err, &se) {
		return se.stage
	}
	var he *httpStatusError
	if errors.As(err, &he) {
		return he.stage
	}
	return ""
}

// sanitizeHTTPError strips URLs (which contain the capability in the query
// string) from *url.Error values produced by net/http.
func sanitizeHTTPError(err error) error {
	if err == nil {
		return nil
	}
	var uerr *url.Error
	if errors.As(err, &uerr) {
		cause := uerr.Err
		// Double-check nested url.Error values.
		cause = sanitizeHTTPError(cause)
		if errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
			return &stagedError{stage: stageContextual, detail: uerr.Op, err: cause}
		}
		return &stagedError{stage: stageNetwork, detail: uerr.Op, err: cause}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return &stagedError{stage: stageContextual, detail: "request canceled", err: err}
	}
	return &stagedError{stage: stageNetwork, detail: "request failed", err: err}
}

// httpStatusError describes an unexpected carrier HTTP status without the
// URL or body.
type httpStatusError struct {
	stage  stage
	op     string
	status int
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("webproxy %s: %s returned HTTP %d %s",
		e.stage, e.op, e.status, http.StatusText(e.status))
}

func statusErr(st stage, op string, code int) error {
	return &httpStatusError{stage: st, op: op, status: code}
}

// ErrUnsupportedBridgeFormat reports a bridge document that does not match a
// pinned, documented server profile.
var ErrUnsupportedBridgeFormat = &stagedError{
	stage:  stageProfile,
	detail: "unsupported bridge format",
}

// ErrClosed reports use of a closed transport.
var ErrClosed = &stagedError{stage: stageClosed, detail: "transport is closed"}
