package webupgrade

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const reservedPortalRoot = "/_portal"

var (
	errUpgradePathRequired = errors.New("upgrade path is required")
	errUpgradePathRoot     = errors.New("upgrade path cannot be /; blanket origin-wide acceleration is not allowed")
)

// NormalizePaths validates and canonicalizes an explicit --upgrade-path allowlist.
func NormalizePaths(rawPaths []string) ([]string, error) {
	if len(rawPaths) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(rawPaths))
	out := make([]string, 0, len(rawPaths))
	for _, raw := range rawPaths {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil, errUpgradePathRequired
		}
		if !strings.HasPrefix(trimmed, "/") {
			return nil, fmt.Errorf("upgrade path %q must start with /", raw)
		}
		if len(trimmed) > 1 && (trimmed[1] == '/' || trimmed[1] == '\\') {
			return nil, fmt.Errorf("upgrade path %q must not start with //", raw)
		}
		if strings.ContainsAny(trimmed, "?#\\") || hasUnsafePathCharacters(trimmed) || hasTraversalSegment(trimmed) {
			return nil, fmt.Errorf("upgrade path %q must be a clean URL path without query, fragment, backslash, or .. segments", raw)
		}
		normalized := utils.NormalizeURLPath(trimmed)
		if normalized == "/" {
			return nil, errUpgradePathRoot
		}
		if PathsOverlap(normalized, reservedPortalRoot) {
			return nil, fmt.Errorf("upgrade path %q conflicts with reserved %s paths", raw, reservedPortalRoot)
		}
		if _, exists := seen[normalized]; !exists {
			seen[normalized] = struct{}{}
			out = append(out, normalized)
		}
	}
	slices.Sort(out)
	return out, nil
}

// MatchPath checks whether rawRequestPath safely matches at least one normalized
// upgrade path prefix on exact path-segment boundaries.
func MatchPath(allowed []string, rawRequestPath string) (string, bool) {
	if len(allowed) == 0 || rawRequestPath == "" || rawRequestPath[0] != '/' {
		return "", false
	}
	if len(rawRequestPath) > 1 && (rawRequestPath[1] == '/' || rawRequestPath[1] == '\\') {
		return "", false
	}
	if strings.ContainsAny(rawRequestPath, "\\?#") || hasUnsafePathCharacters(rawRequestPath) || hasTraversalSegment(rawRequestPath) {
		return "", false
	}
	normalized := utils.NormalizeURLPath(rawRequestPath)
	if normalized == "/" || PathsOverlap(normalized, reservedPortalRoot) {
		return "", false
	}
	for _, prefix := range allowed {
		if normalized == prefix || strings.HasPrefix(normalized, prefix+"/") {
			return normalized, true
		}
	}
	return "", false
}

// PathsOverlap reports whether two canonical path prefixes share any request path.
func PathsOverlap(a, b string) bool {
	a = utils.NormalizeURLPath(a)
	b = utils.NormalizeURLPath(b)
	if a == "/" || b == "/" || a == b {
		return true
	}
	return strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

// IsReservedPath reports whether rawPath targets the reserved /_portal/upgrade/ tree.
func IsReservedPath(rawPath string) bool {
	if rawPath == "" || rawPath[0] != '/' {
		return false
	}
	prefix := strings.TrimSuffix(types.PathWebUpgradePrefix, "/")
	clean := utils.NormalizeURLPath(rawPath)
	return clean == prefix || strings.HasPrefix(clean, types.PathWebUpgradePrefix)
}

func hasUnsafePathCharacters(p string) bool {
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
		if c == '%' {
			if i+2 >= len(p) || !isHexDigit(p[i+1]) || !isHexDigit(p[i+2]) {
				return true
			}
			hi := hexVal(p[i+1])
			lo := hexVal(p[i+2])
			decoded := (hi << 4) | lo
			// Reject encoded '.', '/', '\', or NUL/control bytes so upstream
			// percent-decoding cannot escape the matched segment boundary.
			if decoded < 0x20 || decoded == 0x7f || decoded == '.' || decoded == '/' || decoded == '\\' {
				return true
			}
		}
	}
	return false
}

func hasTraversalSegment(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func hexVal(b byte) byte {
	switch {
	case b >= '0' && b <= '9':
		return b - '0'
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10
	default:
		return b - 'A' + 10
	}
}

// IsStrongETag reports whether raw is a single RFC 9110 strong entity-tag ("...").
func IsStrongETag(raw string) bool {
	s := strings.TrimSpace(raw)
	if len(s) < 3 || s[0] != '"' || s[len(s)-1] != '"' {
		return false
	}
	for i := 1; i < len(s)-1; i++ {
		c := s[i]
		if c == '"' || c < 0x21 || c == 0x7f {
			if c != 0x20 && c != '\t' {
				return false
			}
		}
	}
	return true
}

// CSPAllowsSameOriginScript reports whether every Content-Security-Policy header
// or meta policy in policies permits executing a same-origin external <script src>.
// Portal never weakens or rewrites CSP; when false, bootstrap injection is skipped.
func CSPAllowsSameOriginScript(policies []string) bool {
	for _, header := range policies {
		for policy := range strings.SplitSeq(header, ",") {
			if !singleCSPPolicyAllowsSelfScript(policy) {
				return false
			}
		}
	}
	return true
}

func singleCSPPolicyAllowsSelfScript(rawPolicy string) bool {
	rawPolicy = strings.TrimSpace(rawPolicy)
	if rawPolicy == "" {
		return true
	}
	directives := make(map[string][]string)
	for rawDir := range strings.SplitSeq(rawPolicy, ";") {
		fields := strings.Fields(rawDir)
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[0])
		if _, exists := directives[name]; exists {
			// Per W3C CSP3, duplicate directive names in one policy are ignored.
			continue
		}
		tokens := make([]string, len(fields)-1)
		for i, tok := range fields[1:] {
			tokens[i] = strings.ToLower(strings.TrimSpace(tok))
		}
		directives[name] = tokens
	}

	if sandbox, hasSandbox := directives["sandbox"]; hasSandbox {
		if !slices.Contains(sandbox, "allow-scripts") || !slices.Contains(sandbox, "allow-same-origin") {
			return false
		}
	}

	var effective []string
	var found bool
	for _, name := range []string{"script-src-elem", "script-src", "default-src"} {
		if toks, ok := directives[name]; ok {
			effective = toks
			found = true
			break
		}
	}
	if !found {
		return true
	}
	if slices.Contains(effective, "'strict-dynamic'") || slices.Contains(effective, "'none'") {
		return false
	}
	for _, tok := range effective {
		switch tok {
		case "'self'", "*", "https:", "https://*":
			return true
		}
	}
	return false
}

// extractMetaCSP scans HTML bytes for <meta http-equiv="Content-Security-Policy" content="...">
// tags so static sites defining CSP in HTML markup are respected identically to HTTP headers.
func extractMetaCSP(htmlBytes []byte) []string {
	lower := bytes.ToLower(htmlBytes)
	var out []string
	search := lower
	offset := 0
	for {
		idx := bytes.Index(search, []byte("<meta"))
		if idx < 0 {
			break
		}
		start := offset + idx
		if start+5 < len(lower) {
			next := lower[start+5]
			if next != ' ' && next != '\t' && next != '\r' && next != '\n' && next != '/' && next != '>' {
				search = lower[start+5:]
				offset = start + 5
				continue
			}
		}
		endRel := bytes.IndexByte(lower[start:], '>')
		if endRel < 0 {
			break
		}
		tag := htmlBytes[start : start+endRel+1]
		attrs := parseHTMLTagAttributes(tag)
		if strings.EqualFold(strings.TrimSpace(attrs["http-equiv"]), "content-security-policy") {
			if content, ok := attrs["content"]; ok {
				out = append(out, content)
			}
		}
		offset = start + endRel + 1
		search = lower[offset:]
	}
	return out
}

func parseHTMLTagAttributes(tag []byte) map[string]string {
	attrs := make(map[string]string)
	if len(tag) < 6 {
		return attrs
	}
	s := string(tag[5 : len(tag)-1])
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n' || s[i] == '/') {
			i++
		}
		if i >= len(s) {
			break
		}
		nameStart := i
		for i < len(s) && s[i] != '=' && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n' && s[i] != '/' {
			i++
		}
		name := strings.ToLower(s[nameStart:i])
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n') {
			i++
		}
		if i >= len(s) || s[i] != '=' {
			if name != "" {
				attrs[name] = ""
			}
			continue
		}
		i++ // skip '='
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n') {
			i++
		}
		if i >= len(s) {
			break
		}
		var val string
		if s[i] == '"' || s[i] == '\'' {
			quote := s[i]
			i++
			valStart := i
			for i < len(s) && s[i] != quote {
				i++
			}
			val = s[valStart:i]
			if i < len(s) {
				i++
			}
		} else {
			valStart := i
			for i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n' {
				i++
			}
			val = s[valStart:i]
		}
		if name != "" {
			attrs[name] = val
		}
	}
	return attrs
}
