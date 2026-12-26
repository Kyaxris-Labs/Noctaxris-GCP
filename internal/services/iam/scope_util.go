package iam

import (
	"bytes"
	"encoding/json"
)

// stringListValue accepts either a JSON string or a JSON array of strings.
// It is used for OAuth scope fields that clients send as either shape.
type stringListValue []string

func (s *stringListValue) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*s = nil
		return nil
	}
	if trimmed[0] == '"' {
		var v string
		if err := json.Unmarshal(trimmed, &v); err != nil {
			return err
		}
		*s = []string{v}
		return nil
	}
	var arr []string
	if err := json.Unmarshal(trimmed, &arr); err != nil {
		return err
	}
	*s = arr
	return nil
}
