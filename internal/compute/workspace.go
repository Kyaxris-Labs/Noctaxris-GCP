package compute

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxWorkspaceArchiveBytes   = 512 << 20
	maxWorkspaceArchiveEntries = 20000
)

// archiveWorkspaceDir builds a tar archive with every entry under the
// workspace/ prefix so it can be copied into a step container at "/".
func archiveWorkspaceDir(dir string) ([]byte, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, nil
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("workspace %q is not a directory", dir)
	}

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{
		Name:     "workspace/",
		Mode:     0o777,
		Typeflag: tar.TypeDir,
		ModTime:  time.Now().UTC(),
	}); err != nil {
		return nil, err
	}
	var total int64
	entries := 0
	walkErr := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == dir {
			return nil
		}
		entries++
		if entries > maxWorkspaceArchiveEntries {
			return fmt.Errorf("workspace has too many entries")
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "." || rel == "" || strings.HasPrefix(rel, "../") || strings.HasPrefix(rel, "/") {
			return fmt.Errorf("invalid workspace path %q", rel)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode()
		if !mode.IsRegular() && !mode.IsDir() && mode&os.ModeSymlink == 0 {
			return nil
		}
		linkTarget := ""
		if mode&os.ModeSymlink != 0 {
			linkTarget, err = os.Readlink(p)
			if err != nil {
				return err
			}
		}
		hdr, err := tar.FileInfoHeader(info, linkTarget)
		if err != nil {
			return err
		}
		hdr.Name = "workspace/" + rel
		switch {
		case mode.IsDir():
			hdr.Name += "/"
			hdr.Mode = int64(mode.Perm() | 0o700)
		case mode.IsRegular():
			hdr.Mode = int64(mode.Perm() | 0o600)
			hdr.Size = info.Size()
			total += info.Size()
			if total > maxWorkspaceArchiveBytes {
				return fmt.Errorf("workspace exceeds size limit")
			}
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if !mode.IsRegular() {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		_, copyErr := io.CopyN(tw, f, info.Size())
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
	if walkErr != nil {
		_ = tw.Close()
		return nil, walkErr
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// replaceWorkspaceFromTar clears dir and unpacks a docker archive of a step
// container's /workspace. Paths are validated and extraction never follows a
// symlink parent.
func replaceWorkspaceFromTar(dir string, r io.Reader) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := clearWorkspaceDir(dir); err != nil {
		return err
	}
	tr := tar.NewReader(r)
	var total int64
	entries := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("workspace tar: %w", err)
		}
		entries++
		if entries > maxWorkspaceArchiveEntries {
			return fmt.Errorf("workspace archive has too many entries")
		}
		rel, skip, err := normalizeWorkspaceTarPath(hdr.Name)
		if err != nil {
			return err
		}
		if skip {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := ensureWorkspaceParents(dir, rel); err != nil {
				return err
			}
			full := workspaceJoin(dir, rel)
			if info, err := os.Lstat(full); err == nil {
				if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
					return fmt.Errorf("workspace archive directory conflicts with existing entry %q", rel)
				}
			} else if !os.IsNotExist(err) {
				return err
			}
			perm := fs.FileMode(hdr.Mode) & 0o777
			perm |= 0o700
			if err := os.MkdirAll(full, perm); err != nil {
				return err
			}
			if err := os.Chmod(full, perm); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 || hdr.Size > maxWorkspaceArchiveBytes-total {
				return fmt.Errorf("workspace archive exceeds size limit")
			}
			total += hdr.Size
			if err := ensureWorkspaceParents(dir, rel); err != nil {
				return err
			}
			full := workspaceJoin(dir, rel)
			if info, err := os.Lstat(full); err == nil {
				if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
					return fmt.Errorf("workspace archive file conflicts with existing entry %q", rel)
				}
				if err := os.Remove(full); err != nil {
					return err
				}
			} else if !os.IsNotExist(err) {
				return err
			}
			perm := fs.FileMode(hdr.Mode) & 0o777
			perm |= 0o600
			f, err := os.OpenFile(full, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, io.LimitReader(tr, hdr.Size)); err != nil {
				_ = f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := ensureWorkspaceParents(dir, rel); err != nil {
				return err
			}
			full := workspaceJoin(dir, rel)
			if info, err := os.Lstat(full); err == nil {
				if info.IsDir() {
					return fmt.Errorf("workspace archive symlink conflicts with directory %q", rel)
				}
				if err := os.Remove(full); err != nil {
					return err
				}
			} else if !os.IsNotExist(err) {
				return err
			}
			if err := os.Symlink(hdr.Linkname, full); err != nil {
				return err
			}
		case tar.TypeLink:
			targetRel, skipTarget, err := normalizeWorkspaceTarPath(hdr.Linkname)
			if err != nil {
				return err
			}
			if skipTarget {
				return fmt.Errorf("workspace archive hardlink has invalid target %q", hdr.Linkname)
			}
			if err := ensureWorkspaceParents(dir, rel); err != nil {
				return err
			}
			if err := ensureWorkspaceParents(dir, targetRel); err != nil {
				return err
			}
			full := workspaceJoin(dir, rel)
			targetFull := workspaceJoin(dir, targetRel)
			if info, err := os.Lstat(targetFull); err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("workspace archive hardlink target %q is not a regular file", targetRel)
			}
			if info, err := os.Lstat(full); err == nil {
				if info.IsDir() {
					return fmt.Errorf("workspace archive hardlink conflicts with directory %q", rel)
				}
				if err := os.Remove(full); err != nil {
					return err
				}
			} else if !os.IsNotExist(err) {
				return err
			}
			if err := os.Link(targetFull, full); err != nil {
				return err
			}
		default:
			// Ignore device nodes, FIFOs, and other special entries.
		}
	}
}

func clearWorkspaceDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// normalizeWorkspaceTarPath strips the container archive's workspace/ prefix
// and rejects traversal, Windows separators, drive paths, and invalid bytes.
func normalizeWorkspaceTarPath(raw string) (rel string, skip bool, err error) {
	name := raw
	for strings.HasPrefix(name, "./") {
		name = strings.TrimPrefix(name, "./")
	}
	if name == "" || name == "." {
		return "", true, nil
	}
	if strings.HasPrefix(name, "/") || strings.Contains(name, "\\") ||
		strings.Contains(name, ":") || strings.ContainsRune(name, '\x00') {
		return "", false, fmt.Errorf("workspace archive contains invalid path %q", raw)
	}
	name = strings.TrimSuffix(name, "/")
	for _, part := range strings.Split(name, "/") {
		if part == ".." {
			return "", false, fmt.Errorf("workspace archive path escapes workspace: %q", raw)
		}
	}
	clean := path.Clean(name)
	if clean == "." {
		return "", true, nil
	}
	if clean == ".." || strings.HasPrefix(clean, "../") || path.IsAbs(clean) {
		return "", false, fmt.Errorf("workspace archive path escapes workspace: %q", raw)
	}
	if clean == "workspace" {
		return "", true, nil
	}
	if strings.HasPrefix(clean, "workspace/") {
		clean = strings.TrimPrefix(clean, "workspace/")
	}
	if clean == "" || clean == "." {
		return "", true, nil
	}
	for _, part := range strings.Split(clean, "/") {
		if part == "" || part == "." || part == ".." {
			return "", false, fmt.Errorf("workspace archive path escapes workspace: %q", raw)
		}
	}
	return clean, false, nil
}

func workspaceJoin(root, rel string) string {
	return filepath.Join(root, filepath.FromSlash(rel))
}

func ensureWorkspaceParents(root, rel string) error {
	parent := path.Dir(rel)
	if parent == "." || parent == "" {
		return nil
	}
	cur := root
	for _, part := range strings.Split(parent, "/") {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return fmt.Errorf("workspace archive path escapes workspace")
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			if err := os.Mkdir(cur, 0o755); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("workspace archive traverses symlink directory %q", part)
		}
		if !info.IsDir() {
			return fmt.Errorf("workspace archive parent %q is not a directory", part)
		}
	}
	return nil
}
