package cloudbuild

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseLogsBucketForms(t *testing.T) {
	valid := map[string]string{
		"":                    "",
		"logs-bucket":         "logs-bucket",
		"gs://logs-bucket":    "logs-bucket",
		"gs://logs-bucket/":   "logs-bucket",
		"  gs://logs-bucket ": "logs-bucket",
	}
	for raw, want := range valid {
		got, err := parseLogsBucket(raw)
		if err != nil || got != want {
			t.Fatalf("parseLogsBucket(%q)=%q err=%v want %q", raw, got, err, want)
		}
	}
	invalid := []string{
		"gs://logs-bucket/path",
		"gs://",
		"gs:///logs-bucket",
		"http://logs-bucket",
		"Bad_Bucket",
		"ab",
		"logs-bucket/",
	}
	for _, raw := range invalid {
		if _, err := parseLogsBucket(raw); err == nil {
			t.Fatalf("parseLogsBucket(%q) expected error", raw)
		}
	}
}

func TestParseBuildSourceShapes(t *testing.T) {
	spec, err := parseBuildSource(map[string]any{})
	if err != nil || spec.kind != buildSourceNone {
		t.Fatalf("empty source: spec=%#v err=%v", spec, err)
	}
	spec, err = parseBuildSource(map[string]any{
		"source": map[string]any{
			"storageSource": map[string]any{
				"bucket":     "source-bucket",
				"object":     "source.tar.gz",
				"generation": float64(7),
			},
		},
	})
	if err != nil || spec.kind != buildSourceStorage || spec.storageBucket != "source-bucket" ||
		spec.storageObject != "source.tar.gz" || spec.storageGeneration != 7 {
		t.Fatalf("storageSource: spec=%#v err=%v", spec, err)
	}
	spec, err = parseBuildSource(map[string]any{
		"source": map[string]any{
			"storageSource": map[string]any{
				"bucket":     "source-bucket",
				"object":     "source.tar.gz",
				"generation": "9",
			},
		},
	})
	if err != nil || spec.storageGeneration != 9 {
		t.Fatalf("storageSource string generation: spec=%#v err=%v", spec, err)
	}
	inline := base64.StdEncoding.EncodeToString([]byte("hello"))
	spec, err = parseBuildSource(map[string]any{"source": map[string]any{"inline": inline}})
	if err != nil || spec.kind != buildSourceInline || string(spec.inlineData) != "hello" {
		t.Fatalf("inline: spec=%#v err=%v", spec, err)
	}
	spec, err = parseBuildSource(map[string]any{
		"source": map[string]any{"repoSource": map[string]any{"repoName": "r"}},
	})
	if err != nil || spec.kind != buildSourceRepo {
		t.Fatalf("repoSource: spec=%#v err=%v", spec, err)
	}
	bad := []map[string]any{
		{"source": "not-an-object"},
		{"source": map[string]any{"unknown": "x"}},
		{"source": map[string]any{"storageSource": map[string]any{"bucket": "source-bucket"}}},
		{"source": map[string]any{"storageSource": map[string]any{"bucket": "Bad_Bucket", "object": "x"}}},
		{"source": map[string]any{"storageSource": map[string]any{"bucket": "source-bucket", "object": "x", "generation": "-1"}}},
		{"source": map[string]any{"inline": "not base64!!!"}},
		{"source": map[string]any{"inline": ""}},
		{"source": map[string]any{
			"storageSource": map[string]any{"bucket": "source-bucket", "object": "x"},
			"inline":        inline,
		}},
	}
	for _, cfg := range bad {
		if _, err := parseBuildSource(cfg); err == nil {
			t.Fatalf("parseBuildSource(%#v) expected error", cfg)
		}
	}
}

func TestExtractSourceArchiveRejectsUnsafeEntries(t *testing.T) {
	tarGz := func(entries []tar.Header, bodies map[string]string) []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for _, hdr := range entries {
			h := hdr
			if body, ok := bodies[h.Name]; ok {
				h.Size = int64(len(body))
			}
			if err := tw.WriteHeader(&h); err != nil {
				t.Fatal(err)
			}
			if body, ok := bodies[h.Name]; ok {
				if _, err := tw.Write([]byte(body)); err != nil {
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
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{
			name: "tar traversal",
			data: tarGz([]tar.Header{{Name: "../escape.txt", Typeflag: tar.TypeReg, Mode: 0o644}}, map[string]string{"../escape.txt": "x"}),
			want: "unsafe archive path",
		},
		{
			name: "tar absolute",
			data: tarGz([]tar.Header{{Name: "/abs.txt", Typeflag: tar.TypeReg, Mode: 0o644}}, map[string]string{"/abs.txt": "x"}),
			want: "unsafe archive path",
		},
		{
			name: "tar symlink",
			data: tarGz([]tar.Header{{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}}, nil),
			want: "links are not allowed",
		},
		{
			name: "zip traversal",
			data: func() []byte {
				var buf bytes.Buffer
				zw := zip.NewWriter(&buf)
				w, err := zw.Create("../escape.txt")
				if err != nil {
					t.Fatal(err)
				}
				_, _ = w.Write([]byte("x"))
				if err := zw.Close(); err != nil {
					t.Fatal(err)
				}
				return buf.Bytes()
			}(),
			want: "unsafe archive path",
		},
		{
			name: "zip symlink",
			data: func() []byte {
				var buf bytes.Buffer
				zw := zip.NewWriter(&buf)
				hdr := &zip.FileHeader{Name: "link"}
				hdr.SetMode(os.ModeSymlink | 0o777)
				w, err := zw.CreateHeader(hdr)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = w.Write([]byte("/etc/passwd"))
				if err := zw.Close(); err != nil {
					t.Fatal(err)
				}
				return buf.Bytes()
			}(),
			want: "symlinks are not allowed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dest := t.TempDir()
			err := extractSourceArchive(tc.data, dest)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err=%v want %q", err, tc.want)
			}
			if _, statErr := os.Stat(filepath.Join(filepath.Dir(dest), "escape.txt")); !os.IsNotExist(statErr) {
				t.Fatalf("archive escaped destination: %v", statErr)
			}
		})
	}
}

func TestExtractSourceArchiveValidTarGzAndZip(t *testing.T) {
	dest := t.TempDir()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := "hello"
	if err := tw.WriteHeader(&tar.Header{Name: "dir/file.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := extractSourceArchive(buf.Bytes(), dest); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(dest, "dir", "file.txt")); err != nil || string(data) != body {
		t.Fatalf("tar.gz extract: data=%q err=%v", data, err)
	}

	zipDest := t.TempDir()
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	w, err := zw.Create("zip/file.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := extractSourceArchive(zbuf.Bytes(), zipDest); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(zipDest, "zip", "file.txt")); err != nil || string(data) != body {
		t.Fatalf("zip extract: data=%q err=%v", data, err)
	}
}
