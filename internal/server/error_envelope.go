package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
)

// errorEnvelopeMiddleware rewrites the Go ServeMux default text/plain 404 and
// 405 responses into Google JSON error envelopes.
func errorEnvelopeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fw := &errorEnvelopeWriter{ResponseWriter: w}
		next.ServeHTTP(fw, r)
		fw.finish()
	})
}

type errorEnvelopeWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	suppress    bool
	wroteBody   bool
}

func (w *errorEnvelopeWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *errorEnvelopeWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.status = code
	ct := w.Header().Get("Content-Type")
	if (code == http.StatusNotFound || code == http.StatusMethodNotAllowed) &&
		strings.HasPrefix(strings.ToLower(ct), "text/plain") {
		w.suppress = true
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Del("X-Content-Type-Options")
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *errorEnvelopeWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if !w.suppress {
		return w.ResponseWriter.Write(p)
	}
	if !w.wroteBody {
		w.wroteBody = true
		statusName := gcperrors.StatusNotFound
		message := "Requested entity was not found."
		if w.status == http.StatusMethodNotAllowed {
			statusName = gcperrors.StatusUnimplemented
			message = "Method not allowed."
		}
		_ = json.NewEncoder(w.ResponseWriter).Encode(gcperrors.ErrorBody{
			Error: gcperrors.ErrorDetail{
				Code:    w.status,
				Message: message,
				Status:  statusName,
			},
		})
	}
	return len(p), nil
}

func (w *errorEnvelopeWriter) finish() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.suppress && !w.wroteBody {
		_, _ = w.Write(nil)
	}
}

func (w *errorEnvelopeWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
