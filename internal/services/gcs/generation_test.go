package gcs_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGCSGenerationPreconditionsAndDownload(t *testing.T) {
	mux, _, project := openGCS(t)
	host := "127.0.0.1:4588"
	do := func(method, path, body, ct string) *httptest.ResponseRecorder {
		t.Helper()
		var req *http.Request
		if body == "" {
			req = httptest.NewRequest(method, path, nil)
		} else {
			req = httptest.NewRequest(method, path, strings.NewReader(body))
			if ct == "" {
				ct = "application/json"
			}
			req.Header.Set("Content-Type", ct)
		}
		req.Host = host
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	rec := do(http.MethodPost, "/storage/v1/b?project="+project, `{"name":"gen-b"}`, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodPost, "/upload/storage/v1/b/gen-b/o?uploadType=media&name=g.txt", "gen-body", "text/plain")
	if rec.Code != http.StatusOK {
		t.Fatalf("upload: %d", rec.Code)
	}
	var obj map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &obj)
	genStr := fmt.Sprint(obj["generation"])
	if genStr == "" || genStr == "<nil>" {
		t.Fatalf("no generation in %#v", obj)
	}

	rec = do(http.MethodGet, "/storage/v1/b/gen-b/o/g.txt?generation="+genStr, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get gen: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodGet, "/storage/v1/b/gen-b/o/g.txt?ifGenerationMatch="+genStr, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("match ok: %d", rec.Code)
	}
	rec = do(http.MethodGet, "/storage/v1/b/gen-b/o/g.txt?ifGenerationMatch=999999999", "", "")
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("match fail: %d", rec.Code)
	}
	rec = do(http.MethodGet, "/storage/v1/b/gen-b/o/g.txt?ifGenerationMatch=bad", "", "")
	if rec.Code == http.StatusOK {
		t.Fatal("bad match")
	}
	rec = do(http.MethodGet, "/storage/v1/b/gen-b/o/g.txt?generation=bad", "", "")
	if rec.Code == http.StatusOK {
		t.Fatal("bad generation")
	}
	rec = do(http.MethodGet, "/storage/v1/b/gen-b/o/g.txt?alt=media", "", "")
	if rec.Code != http.StatusOK || rec.Body.String() != "gen-body" {
		t.Fatalf("media: %d %q", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodDelete, "/storage/v1/b/gen-b/o/g.txt?ifGenerationMatch=999999999", "", "")
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("delete mismatch: %d", rec.Code)
	}
	rec = do(http.MethodDelete, "/storage/v1/b/gen-b/o/g.txt?ifGenerationMatch="+genStr, "", "")
	if rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("delete match: %d %s", rec.Code, rec.Body.String())
	}

	rec = do(http.MethodPost, "/storage/v1/b/gen-b/o/x:generateSignedUrl", `{"method":"HEAD"}`, "")
	if rec.Code == http.StatusOK {
		t.Fatal("bad signed method")
	}
	rec = do(http.MethodGet, "/storage/v1/b/no-bucket/o/x.txt", "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing bucket object: %d", rec.Code)
	}

	rec = do(http.MethodPost, "/upload/storage/v1/b/gen-b/o?uploadType=media&name=g.txt", "gen-body-v2", "text/plain")
	if rec.Code != http.StatusOK {
		t.Fatalf("upload v2: %d", rec.Code)
	}
	rec = do(http.MethodPost, "/upload/storage/v1/b/gen-b/o?uploadType=media&name=g.txt", "gen-body-v3", "text/plain")
	if rec.Code != http.StatusOK {
		t.Fatalf("upload v3: %d", rec.Code)
	}
	rec = do(http.MethodGet, "/storage/v1/b/gen-b/o?versions=true", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list versions: %d %s", rec.Code, rec.Body.String())
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) < 2 {
		t.Fatalf("expected >=2 generations, got %d: %#v", len(list.Items), list.Items)
	}
}

func TestGCSVersionedListWithDelimiter(t *testing.T) {
	mux, _, project := openGCS(t)
	do := func(method, path, body, ct string) *httptest.ResponseRecorder {
		t.Helper()
		var req *http.Request
		if body == "" {
			req = httptest.NewRequest(method, path, nil)
		} else {
			req = httptest.NewRequest(method, path, strings.NewReader(body))
			if ct == "" {
				ct = "application/json"
			}
			req.Header.Set("Content-Type", ct)
		}
		req.Host = "127.0.0.1:4588"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	if rec := do(http.MethodPost, "/storage/v1/b?project="+project, `{"name":"gen-delim"}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("create bucket: %d %s", rec.Code, rec.Body.String())
	}
	for _, name := range []string{"daily/a.json", "daily/b.json"} {
		for i := 0; i < 2; i++ {
			rec := do(http.MethodPost, "/upload/storage/v1/b/gen-delim/o?uploadType=media&name="+name, fmt.Sprintf("v%d", i), "text/plain")
			if rec.Code != http.StatusOK {
				t.Fatalf("upload %s: %d %s", name, rec.Code, rec.Body.String())
			}
		}
	}
	rec := do(http.MethodGet, "/storage/v1/b/gen-delim/o?versions=True&delimiter=%2F&prefix=daily%2F", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	var list struct {
		Items []struct {
			Name       string `json:"name"`
			Generation string `json:"generation"`
		} `json:"items"`
		Prefixes []string `json:"prefixes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 4 {
		t.Fatalf("expected 4 versioned items, got %d: %s", len(list.Items), rec.Body.String())
	}
	if len(list.Prefixes) != 0 {
		t.Fatalf("unexpected prefixes %v", list.Prefixes)
	}
	genCounts := map[string]int{}
	for _, item := range list.Items {
		genCounts[item.Name]++
	}
	if genCounts["daily/a.json"] != 2 || genCounts["daily/b.json"] != 2 {
		t.Fatalf("version counts = %v", genCounts)
	}
	rec = do(http.MethodGet, "/storage/v1/b/gen-delim/o?versions=true&delimiter=%2F&prefix=", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list top: %d %s", rec.Code, rec.Body.String())
	}
	var top struct {
		Items    []json.RawMessage `json:"items"`
		Prefixes []string          `json:"prefixes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &top); err != nil {
		t.Fatal(err)
	}
	if len(top.Items) != 0 || len(top.Prefixes) != 1 || top.Prefixes[0] != "daily/" {
		t.Fatalf("top listing = items %d prefixes %v", len(top.Items), top.Prefixes)
	}
}
