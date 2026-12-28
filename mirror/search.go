package mirror

import (
	"sort"
	"strings"
	"time"
	"unicode"
)

// ParsedQuery is a domain-neutral structured search query supporting quoted
// phrases ("exact match"), exclusions (-term), and caller-declared key:value
// operators (such as type:, from:, label:, is:, has:).
type ParsedQuery struct {
	Raw            string
	Terms          []string
	Phrases        []string
	Excludes       []string
	Operators      map[string][]string
	HighlightTerms []string
}

// ScoredField represents one searchable text field and its relevance weight.
type ScoredField struct {
	Name   string
	Text   string
	Weight float64
}

// ParseGlobalQuery parses a user search string into positive terms, exact
// quoted phrases, negated exclusions, and registered key:value operators.
// Any operator key not listed in allowedOperatorKeys is kept as a regular term.
func ParseGlobalQuery(raw string, allowedOperatorKeys ...string) ParsedQuery {
	pq := ParsedQuery{
		Raw:       strings.TrimSpace(raw),
		Operators: map[string][]string{},
	}
	s := pq.Raw
	if s == "" {
		return pq
	}

	allowed := make(map[string]bool, len(allowedOperatorKeys))
	for _, k := range allowedOperatorKeys {
		if lk := strings.ToLower(strings.TrimSpace(k)); lk != "" {
			allowed[lk] = true
		}
	}

	type rawTok struct {
		text   string
		quoted bool
		neg    bool
	}
	var tokens []rawTok
	i := 0
	n := len(s)
	for i < n {
		for i < n && unicode.IsSpace(rune(s[i])) {
			i++
		}
		if i >= n {
			break
		}
		neg := false
		if s[i] == '-' && i+1 < n && !unicode.IsSpace(rune(s[i+1])) {
			neg = true
			i++
		}
		if i < n && s[i] == '"' {
			i++
			start := i
			for i < n && s[i] != '"' {
				i++
			}
			val := strings.TrimSpace(s[start:i])
			if i < n && s[i] == '"' {
				i++
			}
			if val != "" {
				tokens = append(tokens, rawTok{text: val, quoted: true, neg: neg})
			}
			continue
		}
		start := i
		for i < n && !unicode.IsSpace(rune(s[i])) {
			if s[i] == '"' {
				i++
				for i < n && s[i] != '"' {
					i++
				}
				if i < n && s[i] == '"' {
					i++
				}
				break
			}
			i++
		}
		val := strings.TrimSpace(s[start:i])
		if val != "" {
			tokens = append(tokens, rawTok{text: val, quoted: false, neg: neg})
		}
	}

	seenHighlight := map[string]bool{}
	addHighlight := func(v string) {
		low := strings.ToLower(strings.TrimSpace(v))
		if len(low) < 2 || seenHighlight[low] {
			return
		}
		seenHighlight[low] = true
		pq.HighlightTerms = append(pq.HighlightTerms, low)
	}

	for _, tok := range tokens {
		if !tok.quoted && !tok.neg {
			if colon := strings.IndexByte(tok.text, ':'); colon > 0 && colon < len(tok.text)-1 {
				key := strings.ToLower(strings.TrimSpace(tok.text[:colon]))
				val := strings.Trim(strings.TrimSpace(tok.text[colon+1:]), `"`)
				if val != "" && allowed[key] {
					pq.Operators[key] = append(pq.Operators[key], val)
					if key != "type" && key != "in" && key != "kind" && key != "is" && key != "has" {
						addHighlight(val)
					}
					continue
				}
			}
		}

		low := strings.ToLower(strings.TrimSpace(tok.text))
		if low == "" {
			continue
		}
		if tok.neg {
			pq.Excludes = append(pq.Excludes, low)
			continue
		}
		if tok.quoted {
			pq.Phrases = append(pq.Phrases, low)
			addHighlight(low)
			continue
		}
		clean := strings.Trim(low, ",;!?()[]{}")
		if clean == "" {
			continue
		}
		pq.Terms = append(pq.Terms, clean)
		addHighlight(clean)
	}

	sort.SliceStable(pq.HighlightTerms, func(i, j int) bool {
		return len(pq.HighlightTerms[i]) > len(pq.HighlightTerms[j])
	})
	return pq
}

// HasTextQuery reports whether the query contains any positive free-text terms or phrases.
func (pq ParsedQuery) HasTextQuery() bool {
	return len(pq.Terms) > 0 || len(pq.Phrases) > 0
}

// HasAnyConstraint reports whether the query specifies text, exclusions, or operators.
func (pq ParsedQuery) HasAnyConstraint() bool {
	return pq.HasTextQuery() || len(pq.Excludes) > 0 || len(pq.Operators) > 0
}

// OperatorValues returns all values captured for any of the given operator aliases.
func (pq ParsedQuery) OperatorValues(keys ...string) []string {
	var out []string
	for _, k := range keys {
		out = append(out, pq.Operators[strings.ToLower(k)]...)
	}
	return out
}

// ScoreTextFields evaluates weighted multi-field relevance (exact match, prefix,
// phrase match, whole-word match, token coverage, multi-field bonus, and exclusions).
func ScoreTextFields(pq ParsedQuery, fields []ScoredField) (score float64, matched bool, matchedFields []string) {
	var sb strings.Builder
	lowFields := make([]string, len(fields))
	for i, f := range fields {
		lf := strings.ToLower(strings.TrimSpace(f.Text))
		lowFields[i] = lf
		if lf != "" {
			if sb.Len() > 0 {
				sb.WriteByte(' ')
			}
			sb.WriteString(lf)
		}
	}
	combined := sb.String()
	for _, ex := range pq.Excludes {
		if ex != "" && strings.Contains(combined, ex) {
			return 0, false, nil
		}
	}
	if !pq.HasTextQuery() {
		return 10.0, true, nil
	}
	for _, ph := range pq.Phrases {
		if !strings.Contains(combined, ph) {
			return 0, false, nil
		}
	}
	for _, t := range pq.Terms {
		if !strings.Contains(combined, t) {
			return 0, false, nil
		}
	}

	allParts := make([]string, 0, len(pq.Phrases)+len(pq.Terms))
	allParts = append(allParts, pq.Phrases...)
	allParts = append(allParts, pq.Terms...)
	fullQuery := strings.ToLower(strings.TrimSpace(strings.Join(allParts, " ")))

	matchedSet := map[string]bool{}
	for i, f := range fields {
		lf := lowFields[i]
		if lf == "" {
			continue
		}
		fieldHit := false
		if fullQuery != "" {
			if lf == fullQuery {
				score += 120.0 * f.Weight
				fieldHit = true
			} else if strings.HasPrefix(lf, fullQuery) {
				score += 75.0 * f.Weight
				fieldHit = true
			} else if len(pq.Terms) > 1 && strings.Contains(lf, fullQuery) {
				score += 55.0 * f.Weight
				fieldHit = true
			}
		}
		for _, ph := range pq.Phrases {
			if strings.Contains(lf, ph) {
				score += 48.0 * f.Weight
				fieldHit = true
			}
		}
		for _, t := range pq.Terms {
			if strings.Contains(lf, t) {
				fieldHit = true
				if containsWholeWord(lf, t) {
					score += 26.0 * f.Weight
				} else {
					score += 14.0 * f.Weight
				}
				if strings.HasPrefix(lf, t) {
					score += 12.0 * f.Weight
				}
			}
		}
		if fieldHit && f.Name != "" && !matchedSet[f.Name] {
			matchedSet[f.Name] = true
			matchedFields = append(matchedFields, f.Name)
		}
	}
	if len(matchedFields) > 1 {
		score += float64(len(matchedFields)-1) * 12.0
	}
	return score, score > 0, matchedFields
}

// BuildCenteredSnippet extracts a readable, whitespace-normalized excerpt of at
// most maxLen runes centered around the first matching highlight term.
func BuildCenteredSnippet(text string, highlightTerms []string, maxLen int) string {
	clean := strings.Join(strings.Fields(strings.TrimSpace(text)), " ")
	if clean == "" {
		return ""
	}
	if maxLen <= 0 {
		maxLen = 220
	}
	runes := []rune(clean)
	if len(runes) <= maxLen {
		return clean
	}

	low := strings.ToLower(clean)
	matchByte := -1
	for _, term := range highlightTerms {
		if term == "" {
			continue
		}
		if idx := strings.Index(low, strings.ToLower(term)); idx >= 0 {
			if matchByte < 0 || idx < matchByte {
				matchByte = idx
			}
		}
	}

	startRune := 0
	if matchByte > 0 {
		matchRune := len([]rune(clean[:matchByte]))
		lead := maxLen / 3
		if matchRune > lead {
			startRune = matchRune - lead
		}
	}
	if startRune+maxLen > len(runes) {
		startRune = len(runes) - maxLen
	}
	if startRune < 0 {
		startRune = 0
	}
	endRune := startRune + maxLen
	if endRune > len(runes) {
		endRune = len(runes)
	}

	if startRune > 0 {
		for j := startRune; j < startRune+18 && j < endRune; j++ {
			if runes[j] == ' ' {
				startRune = j + 1
				break
			}
		}
	}
	if endRune < len(runes) {
		for j := endRune; j > endRune-18 && j > startRune; j-- {
			if runes[j] == ' ' {
				endRune = j
				break
			}
		}
	}

	out := strings.TrimSpace(string(runes[startRune:endRune]))
	if startRune > 0 {
		out = "…" + out
	}
	if endRune < len(runes) {
		out = out + "…"
	}
	return out
}

// RecencyScoreBoost returns a modest additive score boost for recent ISO-8601 timestamps.
func RecencyScoreBoost(isoTimestamp string, now time.Time) float64 {
	ts, ok := parseLooseTimestamp(isoTimestamp)
	if !ok {
		return 0
	}
	age := now.Sub(ts)
	if age < 0 {
		age = 0
	}
	switch {
	case age <= 7*24*time.Hour:
		return 18
	case age <= 30*24*time.Hour:
		return 12
	case age <= 90*24*time.Hour:
		return 6
	case age <= 365*24*time.Hour:
		return 2
	default:
		return 0
	}
}

// MatchesDateWindow reports whether isoTimestamp falls within the requested
// window ("7d", "30d", "90d", "365d", or "" / "all" for no date limit).
func MatchesDateWindow(isoTimestamp, window string, now time.Time) bool {
	w := strings.ToLower(strings.TrimSpace(window))
	if w == "" || w == "all" {
		return true
	}
	ts, ok := parseLooseTimestamp(isoTimestamp)
	if !ok {
		return false
	}
	age := now.Sub(ts)
	if age < 0 {
		age = 0
	}
	switch w {
	case "7d":
		return age <= 7*24*time.Hour
	case "30d":
		return age <= 30*24*time.Hour
	case "90d":
		return age <= 90*24*time.Hour
	case "365d":
		return age <= 365*24*time.Hour
	default:
		return true
	}
}

func parseLooseTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999Z",
		"2006-01-02 15:04:05Z",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func containsWholeWord(hayLower, term string) bool {
	idx := 0
	for {
		pos := strings.Index(hayLower[idx:], term)
		if pos < 0 {
			return false
		}
		abs := idx + pos
		end := abs + len(term)
		leftOK := abs == 0 || !isASCIIWord(hayLower[abs-1])
		rightOK := end >= len(hayLower) || !isASCIIWord(hayLower[end])
		if leftOK && rightOK {
			return true
		}
		idx = abs + 1
	}
}

func isASCIIWord(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}
