package compute

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveAndRestoreWorkspaceRoundTrip(t *testing.T) {
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "app", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "app", "main.txt"), []byte("hello workspace"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "app", "bin", "run.sh"), []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../main.txt", filepath.Join(src, "app", "bin", "link.txt")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	archive, err := archiveWorkspaceDir(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(archive) == 0 {
		t.Fatal("empty workspace archive")
	}

	dst := t.TempDir()
	if err := os.WriteFile(filepath.Join(dst, "stale.txt"), []byte("remove me"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := replaceWorkspaceFromTar(dst, bytes.NewReader(archive)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dst, "stale.txt")); !os.IsNotExist(err) {
		t.Fatalf("stale file survived restore: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dst, "app", "main.txt"))
	if err != nil || string(data) != "hello workspace" {
		t.Fatalf("restored file=%q err=%v", data, err)
	}
	link, err := os.Readlink(filepath.Join(dst, "app", "bin", "link.txt"))
	if err != nil || link != "../main.txt" {
		t.Fatalf("restored symlink=%q err=%v", link, err)
	}
	info, err := os.Stat(filepath.Join(dst, "app", "bin", "run.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o100 == 0 {
		t.Fatalf("executable bit lost: mode=%v", info.Mode().Perm())
	}
}

func TestRestoreWorkspaceStripsContainerWorkspacePrefix(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "workspace/", Mode: 0o755, Typeflag: tar.TypeDir}); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "workspace/out.txt", Mode: 0o644, Size: 3, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("out")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	if err := replaceWorkspaceFromTar(dst, bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dst, "out.txt"))
	if err != nil || string(data) != "out" {
		t.Fatalf("out.txt=%q err=%v", data, err)
	}
}

func TestRestoreWorkspaceRejectsTraversalAndSymlinkParents(t *testing.T) {
	cases := []struct {
		name    string
		headers []tar.Header
		body    []byte
	}{
		{
			name: "dotdot",
			headers: []tar.Header{
				{Name: "workspace/../escape.txt", Mode: 0o644, Size: 3, Typeflag: tar.TypeReg},
			},
			body: []byte("bad"),
		},
		{
			name: "absolute",
			headers: []tar.Header{
				{Name: "/workspace/escape.txt", Mode: 0o644, Size: 3, Typeflag: tar.TypeReg},
			},
			body: []byte("bad"),
		},
		{
			name: "symlink parent",
			headers: []tar.Header{
				{Name: "workspace/link", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "/tmp"},
				{Name: "workspace/link/escape.txt", Mode: 0o644, Size: 3, Typeflag: tar.TypeReg},
			},
			body: []byte("bad"),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			for i := range tc.headers {
				hdr := tc.headers[i]
				if err := tw.WriteHeader(&hdr); err != nil {
					t.Fatal(err)
				}
				if hdr.Typeflag == tar.TypeReg {
					if _, err := tw.Write(tc.body); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			parent := t.TempDir()
			dst := filepath.Join(parent, "workspace")
			if err := os.MkdirAll(dst, 0o700); err != nil {
				t.Fatal(err)
			}
			err := replaceWorkspaceFromTar(dst, bytes.NewReader(buf.Bytes()))
			if err == nil {
				t.Fatal("expected traversal error")
			}
			if _, statErr := os.Stat(filepath.Join(parent, "escape.txt")); !os.IsNotExist(statErr) {
				t.Fatalf("escape file created outside workspace: %v", statErr)
			}
			if _, statErr := os.Stat(filepath.Join("/tmp", "escape.txt")); !os.IsNotExist(statErr) {
				t.Fatalf("absolute escape file created: %v", statErr)
			}
		})
	}
}

func TestNormalizeWorkspaceTarPathRejectsInvalid(t *testing.T) {
	for _, raw := range []string{"../x", "workspace/../../x", "a\\b", "C:/x", "/abs", "a/:b"} {
		if _, _, err := normalizeWorkspaceTarPath(raw); err == nil {
			t.Fatalf("expected invalid path %q", raw)
		}
	}
	rel, skip, err := normalizeWorkspaceTarPath("./workspace/ok/file.txt")
	if err != nil || skip || rel != "ok/file.txt" {
		t.Fatalf("normalize=%q skip=%v err=%v", rel, skip, err)
	}
	if _, skip, err := normalizeWorkspaceTarPath("workspace/"); err != nil || !skip {
		t.Fatalf("workspace root skip=%v err=%v", skip, err)
	}
	if !strings.Contains(t.Name(), "TestNormalize") {
		t.Fatal("unreachable")
	}
}
