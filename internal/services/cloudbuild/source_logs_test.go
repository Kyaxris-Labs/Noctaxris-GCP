package cloudbuild_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/cloudbuild"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

type tarEntry struct {
	Name     string
	Content  string
	Mode     int64
	Typeflag byte
	Linkname string
}

func makeTarGz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		mode := e.Mode
		if mode == 0 {
			mode = 0o644
		}
		typeflag := e.Typeflag
		if typeflag == 0 {
			typeflag = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.Name,
			Mode:     mode,
			Size:     int64(len(e.Content)),
			Typeflag: typeflag,
			Linkname: e.Linkname,
		}
		if typeflag != tar.TypeReg && typeflag != tar.TypeRegA {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if hdr.Size > 0 {
			if _, err := tw.Write([]byte(e.Content)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type zipEntry struct {
	Name    string
	Content string
	Mode    os.FileMode
}

func makeZip(t *testing.T, entries []zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{Name: e.Name, Method: zip.Deflate}
		if e.Mode != 0 {
			hdr.SetMode(e.Mode)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.Content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func postBuildRaw(t *testing.T, mux *http.ServeMux, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/projects/noctaxris-gcp-local/builds", bytes.NewReader([]byte(body)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func errorStatus(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var env struct {
		Error struct {
			Status string `json:"status"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode error envelope: %v body=%s", err, rec.Body.String())
	}
	return env.Error.Status
}

func createSourceBucket(t *testing.T, st *store.Store, bucket string) {
	t.Helper()
	if _, created, err := st.CreateBucket(bucket, "noctaxris-gcp-local", "US", "STANDARD"); err != nil || !created {
		t.Fatalf("create bucket %q: created=%v err=%v", bucket, created, err)
	}
}

func TestBuildStorageSourceMaterializesIntoWorkspace(t *testing.T) {
	st, mux, svc := setupStepExec(t)
	createSourceBucket(t, st, "cb-source-bucket")
	archive := makeTarGz(t, []tarEntry{
		{Name: "app/main.txt", Content: "from-storage-source"},
		{Name: "scripts/run.sh", Content: "#!/bin/sh\necho hi\n", Mode: 0o755},
	})
	if _, err := st.PutObjectBytes("cb-source-bucket", "source.tar.gz", "application/gzip", archive); err != nil {
		t.Fatal(err)
	}
	var workspace string
	var content string
	svc.StepRunner = &cloudbuild.EngineRunner{
		Store: st,
		ExecuteStep: func(_ context.Context, step cloudbuild.BuildStep) (string, error) {
			workspace = step.WorkspaceDir
			data, err := os.ReadFile(filepath.Join(step.WorkspaceDir, "app", "main.txt"))
			if err != nil {
				return "", err
			}
			content = string(data)
			return "step-ok\n", nil
		},
	}
	body := mustJSON(t, map[string]any{
		"steps": []any{map[string]any{"name": "alpine:3.23"}},
		"source": map[string]any{
			"storageSource": map[string]any{
				"bucket": "cb-source-bucket",
				"object": "source.tar.gz",
			},
		},
	})
	created := postBuild(t, mux, body)
	id, _ := created["id"].(string)
	got := getBuild(t, mux, id)
	if got["status"] != "SUCCESS" {
		t.Fatalf("status=%#v detail=%#v", got["status"], got["statusDetail"])
	}
	if content != "from-storage-source" {
		t.Fatalf("workspace content=%q", content)
	}
	if workspace == "" {
		t.Fatal("step WorkspaceDir is empty")
	}
	if data, err := os.ReadFile(filepath.Join(workspace, "app", "main.txt")); err != nil || string(data) != "from-storage-source" {
		t.Fatalf("workspace file after run: data=%q err=%v", data, err)
	}
	src, _ := got["source"].(map[string]any)
	ss, _ := src["storageSource"].(map[string]any)
	if ss["bucket"] != "cb-source-bucket" || ss["object"] != "source.tar.gz" {
		t.Fatalf("source metadata=%#v", got["source"])
	}
}

func TestBuildStorageSourceHonorsGeneration(t *testing.T) {
	st, mux, svc := setupStepExec(t)
	createSourceBucket(t, st, "cb-gen-bucket")
	v1 := makeTarGz(t, []tarEntry{{Name: "version.txt", Content: "v1"}})
	v2 := makeTarGz(t, []tarEntry{{Name: "version.txt", Content: "v2"}})
	if _, err := st.PutObjectBytes("cb-gen-bucket", "source.tar.gz", "application/gzip", v1); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutObjectBytes("cb-gen-bucket", "source.tar.gz", "application/gzip", v2); err != nil {
		t.Fatal(err)
	}
	var seen string
	svc.StepRunner = &cloudbuild.EngineRunner{
		Store: st,
		ExecuteStep: func(_ context.Context, step cloudbuild.BuildStep) (string, error) {
			data, err := os.ReadFile(filepath.Join(step.WorkspaceDir, "version.txt"))
			if err != nil {
				return "", err
			}
			seen = string(data)
			return "", nil
		},
	}
	body := mustJSON(t, map[string]any{
		"steps": []any{map[string]any{"name": "alpine:3.23"}},
		"source": map[string]any{
			"storageSource": map[string]any{
				"bucket":     "cb-gen-bucket",
				"object":     "source.tar.gz",
				"generation": "1",
			},
		},
	})
	created := postBuild(t, mux, body)
	id, _ := created["id"].(string)
	if got := getBuild(t, mux, id); got["status"] != "SUCCESS" {
		t.Fatalf("generation 1 status=%#v detail=%#v", got["status"], got["statusDetail"])
	}
	if seen != "v1" {
		t.Fatalf("generation 1 content=%q", seen)
	}
	body = mustJSON(t, map[string]any{
		"steps": []any{map[string]any{"name": "alpine:3.23"}},
		"source": map[string]any{
			"storageSource": map[string]any{
				"bucket": "cb-gen-bucket",
				"object": "source.tar.gz",
			},
		},
	})
	created = postBuild(t, mux, body)
	id, _ = created["id"].(string)
	if got := getBuild(t, mux, id); got["status"] != "SUCCESS" {
		t.Fatalf("latest status=%#v detail=%#v", got["status"], got["statusDetail"])
	}
	if seen != "v2" {
		t.Fatalf("latest content=%q", seen)
	}
}

func TestBuildInlineSourceMaterializesArchiveAndPlainContents(t *testing.T) {
	t.Run("archive", func(t *testing.T) {
		st, mux, svc := setupStepExec(t)
		archive := makeTarGz(t, []tarEntry{{Name: "inline/app.txt", Content: "inline-archive"}})
		var content string
		svc.StepRunner = &cloudbuild.EngineRunner{
			Store: st,
			ExecuteStep: func(_ context.Context, step cloudbuild.BuildStep) (string, error) {
				data, err := os.ReadFile(filepath.Join(step.WorkspaceDir, "inline", "app.txt"))
				if err != nil {
					return "", err
				}
				content = string(data)
				return "", nil
			},
		}
		body := mustJSON(t, map[string]any{
			"steps":  []any{map[string]any{"name": "alpine:3.23"}},
			"source": map[string]any{"inline": base64.StdEncoding.EncodeToString(archive)},
		})
		created := postBuild(t, mux, body)
		id, _ := created["id"].(string)
		if got := getBuild(t, mux, id); got["status"] != "SUCCESS" {
			t.Fatalf("status=%#v detail=%#v", got["status"], got["statusDetail"])
		}
		if content != "inline-archive" {
			t.Fatalf("content=%q", content)
		}
	})
	t.Run("plain contents", func(t *testing.T) {
		st, mux, svc := setupStepExec(t)
		var content string
		svc.StepRunner = &cloudbuild.EngineRunner{
			Store: st,
			ExecuteStep: func(_ context.Context, step cloudbuild.BuildStep) (string, error) {
				data, err := os.ReadFile(filepath.Join(step.WorkspaceDir, "source.txt"))
				if err != nil {
					return "", err
				}
				content = string(data)
				return "", nil
			},
		}
		body := mustJSON(t, map[string]any{
			"steps":  []any{map[string]any{"name": "alpine:3.23"}},
			"source": map[string]any{"inline": base64.StdEncoding.EncodeToString([]byte("plain-inline-source"))},
		})
		created := postBuild(t, mux, body)
		id, _ := created["id"].(string)
		if got := getBuild(t, mux, id); got["status"] != "SUCCESS" {
			t.Fatalf("status=%#v detail=%#v", got["status"], got["statusDetail"])
		}
		if content != "plain-inline-source" {
			t.Fatalf("content=%q", content)
		}
	})
}

func TestBuildSourceRejectsUnsafeArchivePaths(t *testing.T) {
	cases := []struct {
		name       string
		archive    func(t *testing.T) []byte
		inline     bool
		wantDetail string
	}{
		{
			name: "tar traversal",
			archive: func(t *testing.T) []byte {
				return makeTarGz(t, []tarEntry{{Name: "../escape.txt", Content: "escape"}})
			},
			wantDetail: "unsafe archive path",
		},
		{
			name: "tar symlink",
			archive: func(t *testing.T) []byte {
				return makeTarGz(t, []tarEntry{{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}})
			},
			wantDetail: "links are not allowed",
		},
		{
			name: "zip traversal",
			archive: func(t *testing.T) []byte {
				return makeZip(t, []zipEntry{{Name: "../escape.txt", Content: "escape"}})
			},
			wantDetail: "unsafe archive path",
		},
		{
			name: "inline traversal",
			archive: func(t *testing.T) []byte {
				return makeTarGz(t, []tarEntry{{Name: "../escape.txt", Content: "escape"}})
			},
			inline:     true,
			wantDetail: "unsafe archive path",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, mux, svc := setupStepExec(t)
			var ran atomic.Int32
			svc.StepRunner = &cloudbuild.EngineRunner{
				Store: st,
				ExecuteStep: func(context.Context, cloudbuild.BuildStep) (string, error) {
					ran.Add(1)
					return "", nil
				},
			}
			archive := tc.archive(t)
			bodyMap := map[string]any{
				"steps": []any{map[string]any{"name": "alpine:3.23"}},
			}
			if tc.inline {
				bodyMap["source"] = map[string]any{"inline": base64.StdEncoding.EncodeToString(archive)}
			} else {
				createSourceBucket(t, st, "cb-unsafe-bucket")
				if _, err := st.PutObjectBytes("cb-unsafe-bucket", "unsafe.tar.gz", "application/gzip", archive); err != nil {
					t.Fatal(err)
				}
				bodyMap["source"] = map[string]any{
					"storageSource": map[string]any{"bucket": "cb-unsafe-bucket", "object": "unsafe.tar.gz"},
				}
			}
			created := postBuild(t, mux, mustJSON(t, bodyMap))
			id, _ := created["id"].(string)
			got := getBuild(t, mux, id)
			if got["status"] != "FAILURE" {
				t.Fatalf("status=%#v detail=%#v", got["status"], got["statusDetail"])
			}
			detail, _ := got["statusDetail"].(string)
			if !strings.Contains(detail, tc.wantDetail) || !strings.Contains(detail, "INVALID_ARGUMENT") {
				t.Fatalf("detail=%q want %q and INVALID_ARGUMENT", detail, tc.wantDetail)
			}
			if ran.Load() != 0 {
				t.Fatal("step must not run after unsafe archive rejection")
			}
			dir, err := st.CbWorkspaceDir(id)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "escape.txt")); !os.IsNotExist(err) {
				t.Fatalf("archive escaped workspace: err=%v", err)
			}
		})
	}
}

func TestBuildLogsBucketPersistsLogsAndRetryUsesNewObject(t *testing.T) {
	st, mux, svc := setupStepExec(t)
	createSourceBucket(t, st, "cb-logs-bucket")
	svc.StepRunner = &cloudbuild.EngineRunner{
		Store: st,
		ExecuteStep: func(context.Context, cloudbuild.BuildStep) (string, error) {
			return "hello-logs\n", nil
		},
	}
	body := mustJSON(t, map[string]any{
		"steps":      []any{map[string]any{"name": "alpine:3.23"}},
		"logsBucket": "gs://cb-logs-bucket",
	})
	created := postBuild(t, mux, body)
	id, _ := created["id"].(string)
	got := getBuild(t, mux, id)
	if got["status"] != "SUCCESS" {
		t.Fatalf("status=%#v detail=%#v", got["status"], got["statusDetail"])
	}
	if got["logsBucket"] != "gs://cb-logs-bucket" {
		t.Fatalf("logsBucket=%#v", got["logsBucket"])
	}
	logURL, _ := got["logUrl"].(string)
	if !strings.HasSuffix(logURL, "/builds/"+id+"/logs") {
		t.Fatalf("logUrl=%q", logURL)
	}
	obj, ok, err := st.GetObject("cb-logs-bucket", store.CbLogObjectName(id), 0)
	if err != nil || !ok {
		t.Fatalf("logs object missing: ok=%v err=%v", ok, err)
	}
	data, err := st.ReadObjectBytes(obj)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "=== Step 0 ===") || !strings.Contains(string(data), "hello-logs") {
		t.Fatalf("logs object=%q", data)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/projects/noctaxris-gcp-local/builds/"+id+"/logs", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "hello-logs") {
		t.Fatalf("buffered logs endpoint: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/v1/projects/noctaxris-gcp-local/builds/"+id+":retry", bytes.NewReader([]byte("{}")))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("retry status=%d body=%s", rec.Code, rec.Body.String())
	}
	retryID := opBuildID(t, rec)
	if retryID == "" || retryID == id {
		t.Fatalf("retry id=%q original=%q", retryID, id)
	}
	if got := getBuild(t, mux, retryID); got["status"] != "SUCCESS" {
		t.Fatalf("retry status=%#v detail=%#v", got["status"], got["statusDetail"])
	}
	if _, ok, err := st.GetObject("cb-logs-bucket", store.CbLogObjectName(retryID), 0); err != nil || !ok {
		t.Fatalf("retry logs object missing: ok=%v err=%v", ok, err)
	}
	if _, ok, err := st.GetObject("cb-logs-bucket", store.CbLogObjectName(id), 0); err != nil || !ok {
		t.Fatalf("original logs object missing after retry: ok=%v err=%v", ok, err)
	}
}

func TestBuildLogsBucketAcceptsPlainBucketName(t *testing.T) {
	st, mux, svc := setupStepExec(t)
	createSourceBucket(t, st, "cb-plain-logs")
	svc.StepRunner = &cloudbuild.EngineRunner{
		Store: st,
		ExecuteStep: func(context.Context, cloudbuild.BuildStep) (string, error) {
			return "plain-log\n", nil
		},
	}
	body := mustJSON(t, map[string]any{
		"steps":      []any{map[string]any{"name": "alpine:3.23"}},
		"logsBucket": "cb-plain-logs",
	})
	created := postBuild(t, mux, body)
	id, _ := created["id"].(string)
	if got := getBuild(t, mux, id); got["status"] != "SUCCESS" {
		t.Fatalf("status=%#v detail=%#v", got["status"], got["statusDetail"])
	}
	if _, ok, err := st.GetObject("cb-plain-logs", store.CbLogObjectName(id), 0); err != nil || !ok {
		t.Fatalf("plain bucket logs object missing: ok=%v err=%v", ok, err)
	}
}

func TestBuildLogsBucketDeletedBeforeFinalizeFailsClosed(t *testing.T) {
	st, mux, svc := setupStepExec(t)
	createSourceBucket(t, st, "cb-vanish-bucket")
	svc.StepRunner = holdRunner{}
	body := mustJSON(t, map[string]any{
		"steps":      []any{map[string]any{"name": "alpine:3.23"}},
		"logsBucket": "gs://cb-vanish-bucket",
	})
	created := postBuild(t, mux, body)
	id, _ := created["id"].(string)
	got := getBuild(t, mux, id)
	name, _ := got["name"].(string)
	b, ok, err := st.GetCbBuild(name)
	if err != nil || !ok {
		t.Fatalf("get build: ok=%v err=%v", ok, err)
	}
	if found, err := st.DeleteBucket("cb-vanish-bucket"); err != nil || !found {
		t.Fatalf("delete bucket: found=%v err=%v", found, err)
	}
	svc.StepRunner = &cloudbuild.EngineRunner{
		Store: st,
		ExecuteStep: func(context.Context, cloudbuild.BuildStep) (string, error) {
			return "vanish-log\n", nil
		},
	}
	if err := svc.StepRunner.Run(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	got = getBuild(t, mux, id)
	if got["status"] != "FAILURE" {
		t.Fatalf("status=%#v detail=%#v", got["status"], got["statusDetail"])
	}
	detail, _ := got["statusDetail"].(string)
	if !strings.Contains(detail, "logsBucket") || !strings.Contains(detail, "bucket not found") {
		t.Fatalf("detail=%q", detail)
	}
}

func TestBuildLogsBucketMissingFailsClosed(t *testing.T) {
	st, mux, svc := setupStepExec(t)
	svc.StepRunner = &cloudbuild.EngineRunner{
		Store: st,
		ExecuteStep: func(context.Context, cloudbuild.BuildStep) (string, error) {
			return "kept-log\n", nil
		},
	}
	body := mustJSON(t, map[string]any{
		"steps":      []any{map[string]any{"name": "alpine:3.23"}},
		"logsBucket": "gs://missing-logs-bucket",
	})
	created := postBuild(t, mux, body)
	id, _ := created["id"].(string)
	got := getBuild(t, mux, id)
	if got["status"] != "FAILURE" {
		t.Fatalf("status=%#v detail=%#v", got["status"], got["statusDetail"])
	}
	detail, _ := got["statusDetail"].(string)
	if !strings.Contains(detail, "logsBucket") || !strings.Contains(detail, "bucket not found") {
		t.Fatalf("detail=%q", detail)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/projects/noctaxris-gcp-local/builds/"+id+"/logs", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "kept-log") {
		t.Fatalf("buffered logs endpoint: %d %s", rec.Code, rec.Body.String())
	}
}

func TestBuildRequestValidationRejectsMalformedSourceAndLogsBucket(t *testing.T) {
	_, mux, _ := setupStepExec(t)
	cases := []struct {
		name string
		body map[string]any
	}{
		{
			name: "logsBucket object path",
			body: map[string]any{"steps": []any{map[string]any{"name": "alpine:3.23"}}, "logsBucket": "gs://bucket/path"},
		},
		{
			name: "logsBucket scheme",
			body: map[string]any{"steps": []any{map[string]any{"name": "alpine:3.23"}}, "logsBucket": "http://bucket"},
		},
		{
			name: "logsBucket invalid name",
			body: map[string]any{"steps": []any{map[string]any{"name": "alpine:3.23"}}, "logsBucket": "Bad_Bucket"},
		},
		{
			name: "storageSource invalid bucket",
			body: map[string]any{
				"steps":  []any{map[string]any{"name": "alpine:3.23"}},
				"source": map[string]any{"storageSource": map[string]any{"bucket": "BadBucket", "object": "x"}},
			},
		},
		{
			name: "storageSource missing object",
			body: map[string]any{
				"steps":  []any{map[string]any{"name": "alpine:3.23"}},
				"source": map[string]any{"storageSource": map[string]any{"bucket": "good-bucket"}},
			},
		},
		{
			name: "inline invalid base64",
			body: map[string]any{
				"steps":  []any{map[string]any{"name": "alpine:3.23"}},
				"source": map[string]any{"inline": "not base64!!!"},
			},
		},
		{
			name: "multiple source shapes",
			body: map[string]any{
				"steps": []any{map[string]any{"name": "alpine:3.23"}},
				"source": map[string]any{
					"storageSource": map[string]any{"bucket": "good-bucket", "object": "x"},
					"inline":        "aGk=",
				},
			},
		},
		{
			name: "unknown source field",
			body: map[string]any{
				"steps":  []any{map[string]any{"name": "alpine:3.23"}},
				"source": map[string]any{"unknown": "x"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := postBuildRaw(t, mux, mustJSON(t, tc.body))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if status := errorStatus(t, rec); status != "INVALID_ARGUMENT" {
				t.Fatalf("error status=%q body=%s", status, rec.Body.String())
			}
		})
	}
}

func TestBuildUnsupportedSourceFailsClosed(t *testing.T) {
	cases := []struct {
		name string
		src  map[string]any
		want string
	}{
		{
			name: "repoSource",
			src:  map[string]any{"repoSource": map[string]any{"projectId": "p", "repoName": "r", "branchName": "main"}},
			want: "repoSource",
		},
		{
			name: "gitSource",
			src:  map[string]any{"gitSource": map[string]any{"url": "https://example.invalid/repo.git"}},
			want: "gitSource",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, mux, svc := setupStepExec(t)
			var ran atomic.Int32
			svc.StepRunner = &cloudbuild.EngineRunner{
				Store: st,
				ExecuteStep: func(context.Context, cloudbuild.BuildStep) (string, error) {
					ran.Add(1)
					return "", nil
				},
			}
			body := mustJSON(t, map[string]any{
				"steps":  []any{map[string]any{"name": "alpine:3.23"}},
				"source": tc.src,
			})
			created := postBuild(t, mux, body)
			id, _ := created["id"].(string)
			got := getBuild(t, mux, id)
			if got["status"] != "FAILURE" {
				t.Fatalf("status=%#v detail=%#v", got["status"], got["statusDetail"])
			}
			detail, _ := got["statusDetail"].(string)
			if !strings.Contains(detail, "FAILED_PRECONDITION") || !strings.Contains(detail, tc.want) {
				t.Fatalf("detail=%q", detail)
			}
			if ran.Load() != 0 {
				t.Fatal("step must not run for unsupported source")
			}
		})
	}
}

func TestBuildSourceFailureFailsClosedWithoutEngine(t *testing.T) {
	_, mux, _ := setupStepExec(t)
	body := mustJSON(t, map[string]any{
		"steps": []any{map[string]any{"name": "alpine:3.23"}},
		"source": map[string]any{
			"storageSource": map[string]any{"bucket": "missing-source-bucket", "object": "source.tar.gz"},
		},
	})
	created := postBuild(t, mux, body)
	id, _ := created["id"].(string)
	got := getBuild(t, mux, id)
	if got["status"] != "FAILURE" {
		t.Fatalf("status=%#v detail=%#v", got["status"], got["statusDetail"])
	}
	detail, _ := got["statusDetail"].(string)
	if !strings.Contains(detail, "FAILED_PRECONDITION") || !strings.Contains(detail, "not found") {
		t.Fatalf("detail=%q", detail)
	}
}

func TestBuildStorageSourceMissingFailsClosed(t *testing.T) {
	t.Run("missing bucket", func(t *testing.T) {
		st, mux, svc := setupStepExec(t)
		var ran atomic.Int32
		svc.StepRunner = &cloudbuild.EngineRunner{
			Store: st,
			ExecuteStep: func(context.Context, cloudbuild.BuildStep) (string, error) {
				ran.Add(1)
				return "", nil
			},
		}
		body := mustJSON(t, map[string]any{
			"steps": []any{map[string]any{"name": "alpine:3.23"}},
			"source": map[string]any{
				"storageSource": map[string]any{"bucket": "missing-source-bucket", "object": "source.tar.gz"},
			},
		})
		created := postBuild(t, mux, body)
		id, _ := created["id"].(string)
		got := getBuild(t, mux, id)
		if got["status"] != "FAILURE" {
			t.Fatalf("status=%#v detail=%#v", got["status"], got["statusDetail"])
		}
		detail, _ := got["statusDetail"].(string)
		if !strings.Contains(detail, "FAILED_PRECONDITION") || !strings.Contains(detail, "bucket") || !strings.Contains(detail, "not found") {
			t.Fatalf("detail=%q", detail)
		}
		if ran.Load() != 0 {
			t.Fatal("step must not run when source bucket is missing")
		}
	})
	t.Run("missing object", func(t *testing.T) {
		st, mux, svc := setupStepExec(t)
		createSourceBucket(t, st, "cb-empty-bucket")
		var ran atomic.Int32
		svc.StepRunner = &cloudbuild.EngineRunner{
			Store: st,
			ExecuteStep: func(context.Context, cloudbuild.BuildStep) (string, error) {
				ran.Add(1)
				return "", nil
			},
		}
		body := mustJSON(t, map[string]any{
			"steps": []any{map[string]any{"name": "alpine:3.23"}},
			"source": map[string]any{
				"storageSource": map[string]any{"bucket": "cb-empty-bucket", "object": "missing.tar.gz"},
			},
		})
		created := postBuild(t, mux, body)
		id, _ := created["id"].(string)
		got := getBuild(t, mux, id)
		if got["status"] != "FAILURE" {
			t.Fatalf("status=%#v detail=%#v", got["status"], got["statusDetail"])
		}
		detail, _ := got["statusDetail"].(string)
		if !strings.Contains(detail, "FAILED_PRECONDITION") || !strings.Contains(detail, "not found") {
			t.Fatalf("detail=%q", detail)
		}
		if ran.Load() != 0 {
			t.Fatal("step must not run when source object is missing")
		}
	})
}
