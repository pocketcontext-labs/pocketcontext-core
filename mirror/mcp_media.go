package mirror

import (
	"encoding/json"
	"strings"
)

// StripBinaryMedia recursively removes inline base64/binary *_data fields
// (such as thumbnail_data, avatar_data, logo_data, media_thumb_data) from
// JSON-compatible Go values so MCP tool responses never flood agent context
// windows with raw image bytes. When a stripped *_data field contained a
// non-empty string, a lightweight boolean indicator ("has_<prefix>": true) is
// added unless already present.
func StripBinaryMedia(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if isBinaryMediaField(k, val) {
				if s, ok := val.(string); ok && strings.TrimSpace(s) != "" {
					prefix := strings.TrimSuffix(k, "_data")
					if prefix != "" {
						hasKey := "has_" + prefix
						if _, exists := x[hasKey]; !exists {
							out[hasKey] = true
						}
					}
				}
				continue
			}
			out[k] = StripBinaryMedia(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = StripBinaryMedia(item)
		}
		return out
	default:
		return v
	}
}

// MarshalWithoutBinaryMedia marshals any Go value (including structs, maps, and
// slices) to compact JSON after stripping inline binary/base64 *_data fields.
func MarshalWithoutBinaryMedia(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return nil, err
	}
	return json.Marshal(StripBinaryMedia(generic))
}

func isBinaryMediaField(key string, val any) bool {
	if !strings.HasSuffix(key, "_data") || len(key) <= len("_data") {
		return false
	}
	s, ok := val.(string)
	if !ok {
		return false
	}
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return true
	}
	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, "data:image/") ||
		strings.HasPrefix(low, "data:audio/") ||
		strings.HasPrefix(low, "data:video/") ||
		strings.HasPrefix(low, "data:application/octet-stream") {
		return true
	}
	return len(trimmed) > 256 && looksLikeBase64(trimmed)
}

func looksLikeBase64(s string) bool {
	if len(s) < 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '+' || c == '/' || c == '=' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}
