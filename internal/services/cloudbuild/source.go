package cloudbuild

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

const (
	maxBuildSourceBytes = 128 << 20
	maxBuildSourceFiles = 10000
)

var errSourceNotArchive = errors.New("source is not a supported archive")

type buildSourceKind string

const (
	buildSourceNone                buildSourceKind = ""
	buildSourceStorage             buildSourceKind = "storageSource"
	buildSourceInline              buildSourceKind = "inline"
	buildSourceRepo                buildSourceKind = "repoSource"
	buildSourceGit                 buildSourceKind = "gitSource"
	buildSourceStorageManifest     buildSourceKind = "storageSourceManifest"
	buildSourceConnectedRepository buildSourceKind = "connectedRepository"
	buildSourceDeveloperConnect    buildSourceKind = "developerConnectConfig"
)

type buildSourceSpec struct {
	kind              buildSourceKind
	storageBucket     string
	storageObject     string
	storageGeneration int64
	inlineData        []byte
}

var knownBuildSourceFields = map[string]bool{
	"storageSource":          true,
	"inline":                 true,
	"repoSource":             true,
	"gitSource":              true,
	"storageSourceManifest":  true,
	"connectedRepository":    true,
	"developerConnectConfig": true,
}

// validateBuildSourceAndLogs checks request syntax before a build is persisted.
// Unsupported source shapes are accepted here so the build keeps its source
// metadata and fails closed during execution with a clear status detail.
func validateBuildSourceAndLogs(cfg map[string]any) error {
	if cfg == nil {
		return nil
	}
	if _, err := parseBuildSource(cfg); err != nil {
		return err
	}
	raw, ok := cfg["logsBucket"]
	if !ok || raw == nil {
		return nil
	}
	s, ok := raw.(string)
	if !ok {
		return fmt.Errorf("logsBucket must be a string")
	}
	_, err := parseLogsBucket(s)
	return err
}

// parseLogsBucket accepts a plain bucket name or gs://bucket (with an optional
// trailing slash) and returns the normalized bucket name.
func parseLogsBucket(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	bucket := raw
	if strings.HasPrefix(bucket, "gs://") {
		bucket = strings.TrimPrefix(bucket, "gs://")
		if strings.HasSuffix(bucket, "/") {
			bucket = strings.TrimSuffix(bucket, "/")
		}
		if bucket == "" || strings.ContainsAny(bucket, `/\`) {
			return "", fmt.Errorf("logsBucket must be a bucket name or gs://bucket")
		}
	} else if strings.ContainsAny(bucket, `/\`) {
		return "", fmt.Errorf("logsBucket must be a bucket name or gs://bucket")
	}
	if err := store.ValidateGCSBucketName(bucket); err != nil {
		return "", fmt.Errorf("invalid logsBucket %q: %w", raw, err)
	}
	return bucket, nil
}

func logsBucketFromBuildJSON(buildJSON string) (string, error) {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(buildJSON), &cfg); err != nil {
		return "", fmt.Errorf("parse build JSON: %w", err)
	}
	if cfg == nil {
		return "", nil
	}
	raw, ok := cfg["logsBucket"]
	if !ok || raw == nil {
		return "", nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("logsBucket must be a string")
	}
	return parseLogsBucket(s)
}

func parseBuildSource(cfg map[string]any) (buildSourceSpec, error) {
	if cfg == nil {
		return buildSourceSpec{}, nil
	}
	raw, ok := cfg["source"]
	if !ok || raw == nil {
		return buildSourceSpec{}, nil
	}
	src, ok := raw.(map[string]any)
	if !ok {
		return buildSourceSpec{}, fmt.Errorf("source must be an object")
	}
	var selected string
	var selectedValue any
	keys := make([]string, 0, len(src))
	for key := range src {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		value := src[key]
		if !knownBuildSourceFields[key] {
			return buildSourceSpec{}, fmt.Errorf("unsupported source field %q", key)
		}
		if value == nil {
			continue
		}
		if selected != "" {
			return buildSourceSpec{}, fmt.Errorf("source must specify only one source location")
		}
		selected = key
		selectedValue = value
	}
	if selected == "" {
		return buildSourceSpec{}, nil
	}
	switch selected {
	case "storageSource":
		m, ok := selectedValue.(map[string]any)
		if !ok {
			return buildSourceSpec{}, fmt.Errorf("source.storageSource must be an object")
		}
		bucket := stringField(m["bucket"])
		object := stringField(m["object"])
		if bucket == "" || object == "" {
			return buildSourceSpec{}, fmt.Errorf("source.storageSource.bucket and object are required")
		}
		if err := store.ValidateGCSBucketName(bucket); err != nil {
			return buildSourceSpec{}, fmt.Errorf("invalid source.storageSource.bucket %q: %w", bucket, err)
		}
		gen, err := parseStorageGeneration(m["generation"])
		if err != nil {
			return buildSourceSpec{}, fmt.Errorf("source.storageSource.generation: %w", err)
		}
		return buildSourceSpec{
			kind:              buildSourceStorage,
			storageBucket:     bucket,
			storageObject:     object,
			storageGeneration: gen,
		}, nil
	case "inline":
		s, ok := selectedValue.(string)
		if !ok {
			return buildSourceSpec{}, fmt.Errorf("source.inline must be a base64 string")
		}
		data, err := decodeInlineBase64(s)
		if err != nil {
			return buildSourceSpec{}, err
		}
		if len(data) > maxBuildSourceBytes {
			return buildSourceSpec{}, fmt.Errorf("source.inline exceeds size limit")
		}
		return buildSourceSpec{kind: buildSourceInline, inlineData: data}, nil
	case "repoSource", "gitSource", "storageSourceManifest", "connectedRepository", "developerConnectConfig":
		if _, ok := selectedValue.(map[string]any); !ok {
			return buildSourceSpec{}, fmt.Errorf("source.%s must be an object", selected)
		}
		return buildSourceSpec{kind: buildSourceKind(selected)}, nil
	default:
		return buildSourceSpec{}, fmt.Errorf("unsupported source field %q", selected)
	}
}

func parseStorageGeneration(v any) (int64, error) {
	if v == nil {
		return 0, nil
	}
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return 0, nil
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid generation %q", t)
		}
		return n, nil
	case float64:
		if t < 0 || t != math.Trunc(t) || t > math.MaxInt64 {
			return 0, fmt.Errorf("invalid generation %v", t)
		}
		return int64(t), nil
	case int:
		if t < 0 {
			return 0, fmt.Errorf("invalid generation %d", t)
		}
		return int64(t), nil
	case int64:
		if t < 0 {
			return 0, fmt.Errorf("invalid generation %d", t)
		}
		return t, nil
	case json.Number:
		n, err := t.Int64()
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid generation %q", t.String())
		}
		return n, nil
	default:
		return 0, fmt.Errorf("invalid generation type")
	}
}

func decodeInlineBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("source.inline is empty")
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	var lastErr error
	for _, enc := range encodings {
		data, err := enc.DecodeString(s)
		if err == nil {
			return data, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("source.inline must be base64-encoded: %w", lastErr)
}

// materializeBuildSource copies the build source into workspaceDir before steps run.
// It only reads the in-process store and never performs outbound network calls.
func materializeBuildSource(st *store.Store, spec buildSourceSpec, workspaceDir string) error {
	if spec.kind == buildSourceNone {
		return nil
	}
	if st == nil {
		return fmt.Errorf("FAILED_PRECONDITION: store required for build source")
	}
	if strings.TrimSpace(workspaceDir) == "" {
		return fmt.Errorf("FAILED_PRECONDITION: build workspace required")
	}
	switch spec.kind {
	case buildSourceStorage:
		if _, ok, err := st.GetBucket(spec.storageBucket); err != nil {
			return fmt.Errorf("FAILED_PRECONDITION: source.storageSource bucket %q: %w", spec.storageBucket, err)
		} else if !ok {
			return fmt.Errorf("FAILED_PRECONDITION: source.storageSource bucket %q not found", spec.storageBucket)
		}
		obj, ok, err := st.GetObject(spec.storageBucket, spec.storageObject, spec.storageGeneration)
		if err != nil {
			return fmt.Errorf("FAILED_PRECONDITION: source.storageSource gs://%s/%s: %w", spec.storageBucket, spec.storageObject, err)
		}
		if !ok {
			if spec.storageGeneration > 0 {
				return fmt.Errorf("FAILED_PRECONDITION: source.storageSource gs://%s/%s generation %d not found",
					spec.storageBucket, spec.storageObject, spec.storageGeneration)
			}
			return fmt.Errorf("FAILED_PRECONDITION: source.storageSource gs://%s/%s not found",
				spec.storageBucket, spec.storageObject)
		}
		if obj.Size > maxBuildSourceBytes {
			return fmt.Errorf("INVALID_ARGUMENT: source.storageSource object exceeds size limit")
		}
		data, err := st.ReadObjectBytes(obj)
		if err != nil {
			return fmt.Errorf("FAILED_PRECONDITION: read source.storageSource bytes: %w", err)
		}
		if err := extractSourceArchive(data, workspaceDir); err != nil {
			if errors.Is(err, errSourceNotArchive) {
				return fmt.Errorf("INVALID_ARGUMENT: source.storageSource object gs://%s/%s must be a .zip or .tar.gz archive",
					spec.storageBucket, spec.storageObject)
			}
			return fmt.Errorf("INVALID_ARGUMENT: source.storageSource archive: %w", err)
		}
		return nil
	case buildSourceInline:
		if len(spec.inlineData) == 0 {
			return fmt.Errorf("INVALID_ARGUMENT: source.inline is empty")
		}
		if isSourceArchive(spec.inlineData) {
			if err := extractSourceArchive(spec.inlineData, workspaceDir); err != nil {
				return fmt.Errorf("INVALID_ARGUMENT: source.inline archive: %w", err)
			}
			return nil
		}
		// Non-archive inline bytes are materialized as a single source file.
		if err := os.WriteFile(filepath.Join(workspaceDir, "source.txt"), spec.inlineData, 0o644); err != nil {
			return fmt.Errorf("INTERNAL: write source.inline: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("FAILED_PRECONDITION: source.%s is not supported offline", spec.kind)
	}
}

func isSourceArchive(data []byte) bool {
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		return true
	}
	if len(data) >= 4 && data[0] == 'P' && data[1] == 'K' &&
		(data[2] == 3 || data[2] == 5 || data[2] == 7) &&
		(data[3] == 4 || data[3] == 6 || data[3] == 8) {
		return true
	}
	return len(data) >= 262 && string(data[257:262]) == "ustar"
}

func extractSourceArchive(data []byte, dest string) error {
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return fmt.Errorf("gzip: %w", err)
		}
		defer func() { _ = zr.Close() }()
		return extractTar(zr, dest)
	}
	if len(data) >= 4 && data[0] == 'P' && data[1] == 'K' &&
		(data[2] == 3 || data[2] == 5 || data[2] == 7) &&
		(data[3] == 4 || data[3] == 6 || data[3] == 8) {
		return extractZip(data, dest)
	}
	if len(data) >= 262 && string(data[257:262]) == "ustar" {
		return extractTar(bytes.NewReader(data), dest)
	}
	return errSourceNotArchive
}

func extractTar(r io.Reader, dest string) error {
	tr := tar.NewReader(r)
	var total int64
	entries := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("tar: %w", err)
		}
		entries++
		if entries > maxBuildSourceFiles {
			return fmt.Errorf("archive has too many entries")
		}
		target, skip, err := safeArchivePath(dest, hdr.Name)
		if err != nil {
			return err
		}
		if skip {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 {
				return fmt.Errorf("invalid size for archive entry %q", hdr.Name)
			}
			if total+hdr.Size > maxBuildSourceBytes {
				return fmt.Errorf("archive exceeds size limit")
			}
			total += hdr.Size
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(0o644)
			if hdr.Mode&0o111 != 0 {
				mode = 0o755
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			_, copyErr := io.CopyN(f, tr, hdr.Size)
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		case tar.TypeXGlobalHeader, tar.TypeXHeader:
			continue
		case tar.TypeSymlink, tar.TypeLink:
			return fmt.Errorf("unsafe archive entry %q: links are not allowed", hdr.Name)
		default:
			return fmt.Errorf("unsafe archive entry %q: unsupported type %d", hdr.Name, hdr.Typeflag)
		}
	}
}

func extractZip(data []byte, dest string) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return fmt.Errorf("zip: %w", err)
	}
	if len(zr.File) > maxBuildSourceFiles {
		return fmt.Errorf("archive has too many entries")
	}
	var total int64
	for _, f := range zr.File {
		target, skip, err := safeArchivePath(dest, f.Name)
		if err != nil {
			return err
		}
		if skip {
			continue
		}
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			return fmt.Errorf("unsafe archive entry %q: symlinks are not allowed", f.Name)
		}
		if f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/") {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if !mode.IsRegular() {
			return fmt.Errorf("unsafe archive entry %q: unsupported file type", f.Name)
		}
		if f.UncompressedSize64 > uint64(maxBuildSourceBytes) ||
			total+int64(f.UncompressedSize64) > maxBuildSourceBytes {
			return fmt.Errorf("archive exceeds size limit")
		}
		total += int64(f.UncompressedSize64)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		fileMode := os.FileMode(0o644)
		if mode&0o111 != 0 {
			fileMode = 0o755
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, fileMode)
		if err != nil {
			_ = rc.Close()
			return err
		}
		_, copyErr := io.CopyN(out, rc, int64(f.UncompressedSize64))
		closeOutErr := out.Close()
		closeRCErr := rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeOutErr != nil {
			return closeOutErr
		}
		if closeRCErr != nil {
			return closeRCErr
		}
	}
	return nil
}

func safeArchivePath(dest, name string) (target string, skip bool, err error) {
	if name == "" {
		return "", true, nil
	}
	if strings.ContainsRune(name, 0) {
		return "", false, fmt.Errorf("unsafe archive path %q", name)
	}
	normalized := strings.ReplaceAll(name, `\`, "/")
	if strings.HasPrefix(normalized, "/") || strings.Contains(normalized, ":") {
		return "", false, fmt.Errorf("unsafe archive path %q", name)
	}
	clean := path.Clean(normalized)
	if clean == "." {
		return "", true, nil
	}
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", false, fmt.Errorf("unsafe archive path %q", name)
	}
	target = filepath.Join(dest, filepath.FromSlash(clean))
	rel, err := filepath.Rel(dest, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false, fmt.Errorf("unsafe archive path %q", name)
	}
	return target, false, nil
}
