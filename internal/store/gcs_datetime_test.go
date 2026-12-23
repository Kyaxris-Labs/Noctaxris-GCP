package store

import "testing"

func TestFormatGCSDateTimeMillis(t *testing.T) {
	got := FormatGCSDateTime("2026-12-23T11:38:44.397632681Z")
	if got != "2026-12-23T11:38:44.397Z" {
		t.Fatalf("FormatGCSDateTime nano = %q", got)
	}
	got = FormatGCSDateTime("2026-12-23T11:38:44Z")
	if got != "2026-12-23T11:38:44.000Z" {
		t.Fatalf("FormatGCSDateTime seconds = %q", got)
	}
	if FormatGCSDateTime("") != "" {
		t.Fatal("empty timestamp should stay empty")
	}
}
