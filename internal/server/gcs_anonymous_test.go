package server_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAnonymousStorageJSONReadsUseAllUsers(t *testing.T) {
	srv, cfg := testServer(t)
	project := cfg.ProjectID
	root := "Bearer " + cfg.RootAccessToken
	call := func(method, path, body, auth string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	if rec := call(http.MethodPost, "/storage/v1/b?project="+project, `{"name":"pub-anon"}`, root); rec.Code != http.StatusOK {
		t.Fatalf("create bucket status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodPost, "/upload/storage/v1/b/pub-anon/o?uploadType=media&name=a.txt", "public-bytes", root); rec.Code != http.StatusOK {
		t.Fatalf("upload status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodGet, "/storage/v1/b/pub-anon/o/a.txt", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous get without allUsers status=%d body=%s", rec.Code, rec.Body.String())
	}
	iam := `{"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}`
	if rec := call(http.MethodPut, "/storage/v1/b/pub-anon/iam", iam, root); rec.Code != http.StatusOK {
		t.Fatalf("set iam status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodGet, "/storage/v1/b/pub-anon/o", "", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "a.txt") {
		t.Fatalf("anonymous list status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodGet, "/storage/v1/b/pub-anon/o/a.txt?alt=media", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("anonymous get status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec := call(http.MethodGet, "/storage/v1/b/pub-anon/o/a.txt?alt=media", "", "")
	if got, _ := io.ReadAll(rec.Body); string(got) != "public-bytes" {
		t.Fatalf("anonymous media body=%q", got)
	}

	if rec := call(http.MethodPost, "/storage/v1/b?project="+project, `{"name":"priv-anon"}`, root); rec.Code != http.StatusOK {
		t.Fatalf("create private bucket status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodGet, "/storage/v1/b/priv-anon/o", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous private list status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodPut, "/storage/v1/b/pub-anon/iam", iam, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous setIamPolicy status=%d body=%s", rec.Code, rec.Body.String())
	}
}
