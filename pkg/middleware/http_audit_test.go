package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"fslog/pkg/fslog"
	"fslog/pkg/middleware"
)

func TestSyncAuditMiddleware(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 18, 18, 0, 0, 0, time.UTC)
	clk := fslog.NewFakeClock(t0)
	g, err := fslog.NewGenesis("http-audit", t0, 15*time.Minute)
	if err != nil {
		t.Fatalf("NewGenesis: %v", err)
	}
	lg, err := fslog.Init(fslog.Config{Dir: dir, SyncMode: fslog.SyncEveryEntry, Clock: clk}, g)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	handler := middleware.SyncAuditMiddleware(lg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("approved"))
	}))

	clk.Advance(time.Second)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/transfers/approve", nil)
	req.Header.Set("X-Actor", "officer-07")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated || rec.Body.String() != "approved" {
		t.Fatalf("unexpected response: status=%d body=%q", rec.Code, rec.Body.String())
	}
	if err := lg.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	rep, entries, err := fslog.VerifyAndQuery(fslog.VerifyOptions{Dir: dir, Genesis: g}, nil)
	if err != nil {
		t.Fatalf("VerifyAndQuery: %v", err)
	}
	if rep.Entries != 1 || len(entries) != 1 {
		t.Fatalf("expected 1 verified audit entry, got report=%+v len=%d", rep, len(entries))
	}
}
