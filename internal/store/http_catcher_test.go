package store

import (
	"encoding/json"
	"testing"
)

func TestHTTPCatcherRecordsOptionalAuthorization(t *testing.T) {
	ClearHTTPCatcher()
	t.Cleanup(ClearHTTPCatcher)

	RecordHTTPCatcher("only-body")
	RecordHTTPCatcherDelivery("with-header", "Bearer token")

	bodies := ListHTTPCatcher()
	if len(bodies) != 2 || bodies[0] != "only-body" || bodies[1] != "with-header" {
		t.Fatalf("bodies = %#v", bodies)
	}
	got := ListHTTPCatcherDeliveries()
	if len(got) != 2 || got[0].Body != "only-body" || got[0].Authorization != "" || got[1].Body != "with-header" || got[1].Authorization != "Bearer token" {
		t.Fatalf("deliveries = %#v", got)
	}

	raw, err := json.Marshal(map[string]any{"deliveries": got})
	if err != nil {
		t.Fatal(err)
	}
	var dump map[string]any
	if err := json.Unmarshal(raw, &dump); err != nil {
		t.Fatal(err)
	}
	deliveries, _ := dump["deliveries"].([]any)
	if len(deliveries) != 2 {
		t.Fatalf("encoded = %s", raw)
	}
	first, _ := deliveries[0].(map[string]any)
	if first["body"] != "only-body" {
		t.Fatalf("first = %#v", first)
	}
	if _, ok := first["authorization"]; ok {
		t.Fatalf("empty authorization encoded: %#v", first)
	}
	second, _ := deliveries[1].(map[string]any)
	if second["body"] != "with-header" || second["authorization"] != "Bearer token" {
		t.Fatalf("second = %#v", second)
	}
}
