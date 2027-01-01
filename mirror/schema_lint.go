package mirror

import (
	"fmt"
	"strings"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TextFieldLintOptions configures CheckTextFieldLimits.
type TextFieldLintOptions struct {
	// MinLargeMax is the minimum required TextField.Max for large-content fields
	// (defaults to 16384 when <= 0).
	MinLargeMax int
	// MinMediaDataMax is the minimum required TextField.Max for inline base64
	// media/avatar/thumbnail columns (*_data) (defaults to 65536 when <= 0).
	MinMediaDataMax int
	// ExtraLargeFields adds caller-specific field names that must declare an
	// explicit Max above PocketBase's 5000-character implicit default.
	ExtraLargeFields []string
}

// DefaultLargeTextFieldNames lists column names that routinely exceed
// PocketBase's implicit 5000-character TextField limit in mirror applications.
var DefaultLargeTextFieldNames = map[string]bool{
	"body":            true,
	"body_html":       true,
	"body_text":       true,
	"body_md":         true,
	"content_md":      true,
	"bio":             true,
	"about":           true,
	"notes":           true,
	"caption":         true,
	"description":     true,
	"snippet":         true,
	"summary":         true,
	"summary_md":      true,
	"summary_tldr":    true,
	"transcript_text": true,
	"template":        true,
	"quoted_body":     true,
	"raw_json":        true,
	"headers_json":    true,
	"value_json":      true,
}

// CheckTextFieldLimits inspects every base collection in app and returns a list
// of violations where a large text or inline media column omits an explicit
// TextField.Max (which silently falls back to PocketBase's 5000-char limit and
// causes HTTP 400/500 failures on live ingest).
func CheckTextFieldLimits(app core.App, opts TextFieldLintOptions) ([]string, error) {
	minLarge := opts.MinLargeMax
	if minLarge <= 0 {
		minLarge = 16384
	}
	minMedia := opts.MinMediaDataMax
	if minMedia <= 0 {
		minMedia = 65536
	}
	extra := make(map[string]bool, len(opts.ExtraLargeFields))
	for _, f := range opts.ExtraLargeFields {
		extra[strings.ToLower(strings.TrimSpace(f))] = true
	}

	cols, err := app.FindAllCollections(core.CollectionTypeBase)
	if err != nil {
		return nil, err
	}

	var violations []string
	for _, col := range cols {
		if strings.HasPrefix(col.Name, "_") {
			continue
		}
		for _, field := range col.Fields {
			tf, ok := field.(*core.TextField)
			if !ok || tf == nil {
				continue
			}
			lname := strings.ToLower(tf.Name)
			switch {
			case strings.HasSuffix(lname, "_data"):
				if tf.Max < minMedia {
					violations = append(violations, fmt.Sprintf("%s.%s: TextField.Max=%d < required %d for inline media/data column (0 defaults to 5000 in PocketBase)", col.Name, tf.Name, tf.Max, minMedia))
				}
			case DefaultLargeTextFieldNames[lname] || extra[lname] ||
				strings.HasSuffix(lname, "_json") ||
				strings.HasSuffix(lname, "_md") ||
				strings.HasSuffix(lname, "_text"):
				if tf.Max < minLarge {
					violations = append(violations, fmt.Sprintf("%s.%s: TextField.Max=%d < required %d for large text column (0 defaults to 5000 in PocketBase)", col.Name, tf.Name, tf.Max, minLarge))
				}
			}
		}
	}
	return violations, nil
}
