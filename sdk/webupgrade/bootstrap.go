package webupgrade

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/net/html"

	"github.com/gosuda/portal-tunnel/v2/types"
)

func stripInjectedIfNoneMatch(hdr http.Header) bool {
	inm := hdr.Get("If-None-Match")
	if inm == "" || !strings.Contains(inm, injectedETagSuffix) {
		return false
	}
	hdr.Set("If-None-Match", strings.ReplaceAll(inm, injectedETagSuffix, `"`))
	return true
}

func hasSignedOrIntegrityHeaders(h http.Header) bool {
	for _, name := range []string{
		"Signature",
		"Signature-Input",
		"Digest",
		"Content-Digest",
		"Repr-Digest",
		"Content-MD5",
		"X-Content-Signature",
	} {
		if len(h.Values(name)) > 0 {
			return true
		}
	}
	return false
}

type htmlBootstrapWriter struct {
	http.ResponseWriter
	reqMethod      string
	statusCode     int
	hadInjectedINM bool
	decided        bool
	passthrough    bool
	buf            bytes.Buffer
}

func (w *htmlBootstrapWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	if w.decided {
		return
	}
	w.decided = true
	w.statusCode = code
	if !w.eligibleResponse(code) {
		if code == http.StatusNotModified && w.hadInjectedINM {
			if etag := strings.TrimSpace(w.Header().Get("ETag")); strings.HasSuffix(etag, `"`) && !strings.HasSuffix(etag, injectedETagSuffix) {
				w.Header().Set("ETag", strings.TrimSuffix(etag, `"`)+injectedETagSuffix)
			}
		}
		w.passthrough = true
		w.ResponseWriter.WriteHeader(code)
	}
}

func (w *htmlBootstrapWriter) eligibleResponse(code int) bool {
	if code != http.StatusOK || w.reqMethod != http.MethodGet {
		return false
	}
	hdr := w.Header()
	if strings.TrimSpace(hdr.Get("Content-Encoding")) != "" || strings.TrimSpace(hdr.Get("Content-Range")) != "" {
		return false
	}
	if hasSignedOrIntegrityHeaders(hdr) {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(hdr.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, "text/html") {
		return false
	}
	return CSPAllowsSameOriginScript(hdr.Values("Content-Security-Policy"))
}

func (w *htmlBootstrapWriter) Write(p []byte) (int, error) {
	if !w.decided {
		if len(w.Header().Values("Content-Type")) == 0 && len(p) > 0 {
			w.Header().Set("Content-Type", http.DetectContentType(p))
		}
		w.WriteHeader(http.StatusOK)
	}
	if w.passthrough {
		return w.ResponseWriter.Write(p)
	}
	if w.buf.Len()+len(p) > maxInspectHTMLBytes {
		if err := w.startPassthrough(); err != nil {
			return 0, err
		}
		return w.ResponseWriter.Write(p)
	}
	return w.buf.Write(p)
}

// A streaming response cannot be inspected as a complete HTML document.
func (w *htmlBootstrapWriter) startPassthrough() error {
	if !w.decided {
		w.WriteHeader(http.StatusOK)
	}
	if w.passthrough {
		return nil
	}
	w.passthrough = true
	w.ResponseWriter.WriteHeader(w.statusCode)
	if w.buf.Len() == 0 {
		return nil
	}
	_, err := w.buf.WriteTo(w.ResponseWriter)
	return err
}

func (w *htmlBootstrapWriter) FlushError() error {
	if err := w.startPassthrough(); err != nil {
		return err
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *htmlBootstrapWriter) Flush() {
	_ = w.FlushError()
}

func (w *htmlBootstrapWriter) finish() {
	if !w.decided {
		w.WriteHeader(http.StatusOK)
	}
	if w.passthrough {
		return
	}
	raw := w.buf.Bytes()
	offset := bootstrapOffset(raw)
	if offset < 0 {
		_ = w.startPassthrough()
		return
	}

	hdr := w.Header()
	hdr.Set("Content-Length", strconv.Itoa(len(raw)+len(bootstrapScriptTag)))
	if etag := strings.TrimSpace(hdr.Get("ETag")); strings.HasSuffix(etag, `"`) && !strings.HasSuffix(etag, injectedETagSuffix) {
		hdr.Set("ETag", strings.TrimSuffix(etag, `"`)+injectedETagSuffix)
	}
	w.ResponseWriter.WriteHeader(w.statusCode)
	_, _ = w.ResponseWriter.Write(raw[:offset])
	_, _ = io.WriteString(w.ResponseWriter, bootstrapScriptTag)
	_, _ = w.ResponseWriter.Write(raw[offset:])
}

// Use byte offsets in the original document, not lowercased or reserialized
// markup. Raw text (including script strings) and comments aren't end tags.
func bootstrapOffset(raw []byte) int {
	if len(raw) == 0 || bytes.Contains(raw, []byte(types.PathWebUpgradeBootstrap)) {
		return -1
	}
	z := html.NewTokenizer(bytes.NewReader(raw))
	offset, insert := 0, -1
	for {
		kind := z.Next()
		start := offset
		offset += len(z.Raw())
		switch kind {
		case html.ErrorToken:
			if !errors.Is(z.Err(), io.EOF) {
				return -1
			}
			return insert
		case html.EndTagToken:
			name, _ := z.TagName()
			if insert < 0 && (string(name) == "head" || string(name) == "body") {
				insert = start
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			name, more := z.TagName()
			if string(name) != "meta" {
				continue
			}
			var equiv, content string
			for more {
				var key, val []byte
				key, val, more = z.TagAttr()
				switch string(key) {
				case "http-equiv":
					equiv = string(val)
				case "content":
					content = string(val)
				}
			}
			if strings.EqualFold(strings.TrimSpace(equiv), "content-security-policy") && !CSPAllowsSameOriginScript([]string{content}) {
				return -1
			}
		}
	}
}
