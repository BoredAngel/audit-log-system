package middleware

import (
	"encoding/json"
	"net/http"

	"fslog/pkg/fslog"
)

// AuditEvent captures the minimal request metadata committed synchronously before response completion.
type AuditEvent struct {
	Actor  string `json:"actor"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Status int    `json:"status"`
}

type bufferedResponseWriter struct {
	header http.Header
	status int
	body   []byte
}

func newBufferedResponseWriter() *bufferedResponseWriter {
	return &bufferedResponseWriter{header: make(http.Header), status: http.StatusOK}
}

func (w *bufferedResponseWriter) Header() http.Header         { return w.header }
func (w *bufferedResponseWriter) WriteHeader(code int)        { w.status = code }
func (w *bufferedResponseWriter) Write(p []byte) (int, error) { w.body = append(w.body, p...); return len(p), nil }

// SyncAuditMiddleware wraps next and synchronously commits (actor, method, path, status)
// to logger BEFORE writing the HTTP response to the client, closing async queue tamper windows (RQ8).
func SyncAuditMiddleware(logger *fslog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := newBufferedResponseWriter()
		next.ServeHTTP(buf, r)

		actor := r.Header.Get("X-Actor")
		if actor == "" {
			actor = "anonymous"
		}
		payload, err := json.Marshal(AuditEvent{
			Actor:  actor,
			Method: r.Method,
			Path:   r.URL.Path,
			Status: buf.status,
		})
		if err != nil {
			http.Error(w, "audit serialization failed", http.StatusInternalServerError)
			return
		}
		if _, err := logger.Append(payload); err != nil {
			http.Error(w, "audit logging failed", http.StatusInternalServerError)
			return
		}
		for k, vals := range buf.header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(buf.status)
		_, _ = w.Write(buf.body)
	})
}
