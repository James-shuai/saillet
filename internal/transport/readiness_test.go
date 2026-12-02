package transport

import (
	"net/http/httptest"
	"testing"
)

func TestReadinessRejectsMissingCompiledMigration(t *testing.T) {
	h := setup(t)
	check := func(want int) {
		t.Helper()
		response := httptest.NewRecorder()
		h.handler.ServeHTTP(response, httptest.NewRequest("GET", "/readyz", nil))
		if response.Code != want {
			t.Fatalf("readiness=%d, want=%d", response.Code, want)
		}
	}
	check(200)
	// The original core schema remains present, so checking COUNT(*) would
	// falsely report this database ready for a newer binary.
	if err := h.db.Exec("DELETE FROM schema_migrations WHERE version = ?", "002_credentials.sql").Error; err != nil {
		t.Fatal(err)
	}
	check(503)
}
