package store

import "sync"

// HTTPCatcherDelivery is one recorded catcher payload.
// Authorization is the outbound Authorization header value when the sender minted one.
type HTTPCatcherDelivery struct {
	Body          string `json:"body"`
	Authorization string `json:"authorization,omitempty"`
}

var (
	httpCatcherMu   sync.Mutex
	httpCatcherMsgs []HTTPCatcherDelivery
)

// RecordHTTPCatcher appends a lab HTTP catcher delivery body
// (Pub/Sub push, Eventarc, Scheduler, Cloud Tasks, or POST accept).
func RecordHTTPCatcher(body string) {
	RecordHTTPCatcherDelivery(body, "")
}

// RecordHTTPCatcherDelivery appends a body and an optional Authorization header value.
// An empty authorization is omitted from the public dump.
func RecordHTTPCatcherDelivery(body, authorization string) {
	httpCatcherMu.Lock()
	defer httpCatcherMu.Unlock()
	httpCatcherMsgs = append(httpCatcherMsgs, HTTPCatcherDelivery{
		Body:          body,
		Authorization: authorization,
	})
}

// ListHTTPCatcher returns a copy of recorded catcher payload bodies.
func ListHTTPCatcher() []string {
	httpCatcherMu.Lock()
	defer httpCatcherMu.Unlock()
	out := make([]string, len(httpCatcherMsgs))
	for i, d := range httpCatcherMsgs {
		out[i] = d.Body
	}
	return out
}

// ListHTTPCatcherDeliveries returns bodies and optional Authorization values.
func ListHTTPCatcherDeliveries() []HTTPCatcherDelivery {
	httpCatcherMu.Lock()
	defer httpCatcherMu.Unlock()
	out := make([]HTTPCatcherDelivery, len(httpCatcherMsgs))
	copy(out, httpCatcherMsgs)
	return out
}

// ClearHTTPCatcher resets catcher state (tests).
func ClearHTTPCatcher() {
	httpCatcherMu.Lock()
	defer httpCatcherMu.Unlock()
	httpCatcherMsgs = nil
}
