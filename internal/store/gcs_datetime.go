package store

import (
	"strings"
	"time"
)

// gcsDateTimeLayout matches Cloud Storage JSON datetime fields: RFC 3339 with
// millisecond precision. Nanosecond stamps make gcloud warn and truncate.
const gcsDateTimeLayout = "2006-01-02T15:04:05.000Z"

// FormatGCSDateTime renders a stored GCS timestamp as millisecond RFC 3339.
func FormatGCSDateTime(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC().Format(gcsDateTimeLayout)
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC().Format(gcsDateTimeLayout)
	}
	return raw
}
