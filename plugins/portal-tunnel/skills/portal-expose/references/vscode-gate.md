# Cross-Platform `vscode-gate` Reference Proxy

Use this pure-Go (`go 1.22+`, zero external dependencies) local reverse proxy when `references/vscode-web.md` calls for a password login prompt, Gzip and RAM static bundle caching, Keyless TLS keep-alive tuning, multiple workspace root listeners, dynamic `?folder=` switching, or automatic Desktop VS Code settings, keybindings, and snippets synchronization.

## State Directory and Permissions

Create the state directory **outside** every git repository and restrict permissions before writing `state.json` or Portal identity files:

- **Linux**: `${XDG_DATA_HOME:-$HOME/.local/share}/portal-tunnel/vscode-web` (`chmod 700`)
- **macOS**: `$HOME/Library/Application Support/Portal Tunnel/vscode-web` (`chmod 700`)
- **Windows**: `%LOCALAPPDATA%\portal\vscode-web` (`icacls <dir> /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"`)

Locate the VS Code CLI binary that provides `serve-web`:

- **Linux / macOS**: `command -v code-tunnel || command -v code`
- **Windows**: `%LOCALAPPDATA%\Programs\Microsoft VS Code\bin\code-tunnel.exe` (or `Get-Command code-tunnel, code`)

## Source Files (`gate/`)

Place `go.mod` and `main.go` under `<state-dir>/gate/` and build `<state-dir>/vscode-gate` (or `vscode-gate.exe` on Windows).

### `go.mod`

```go
module local/vscode-gate

go 1.22
```

### `main.go`

```go
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	authCookieName = "__portal_vscode_auth"
	loginPath      = "/_portal_vscode_login"
	logoutPath     = "/_portal_vscode_logout"
	pingPath       = "/_portal_vscode_ping"
	hashIterations = 100000
	sessionTTL     = 7 * 24 * time.Hour
)

type FolderListener struct {
	ListenAddr    string `json:"listen_addr"`
	DefaultFolder string `json:"default_folder"`
}

type GateState struct {
	ListenAddr      string           `json:"listen_addr"`
	UpstreamPort    int              `json:"upstream_port"`
	CodeTunnelBin   string           `json:"code_tunnel_bin"`
	DefaultFolder   string           `json:"default_folder"`
	SyncSettings    bool             `json:"sync_settings"`
	ExtraListeners  []FolderListener `json:"extra_listeners,omitempty"`
	InternalToken   string           `json:"internal_token"`
	SessionKeyHex   string           `json:"session_key_hex"`
	PasswordSaltHex string           `json:"password_salt_hex"`
	PasswordHashHex string           `json:"password_hash_hex"`
}

type folderCtxKey struct{}

// resolveFolderURIPath validates a local directory (absolute or relative to baseDir)
// and formats it as a VS Code remote folderUri.path ("/C:/workspace" on Windows, "/workspace" on Unix).
func resolveFolderURIPath(raw, baseDir string) (uriPath string, canonicalQuery bool, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, false
	}
	origSlash := strings.ReplaceAll(s, `\`, `/`)
	candidate := s
	if runtime.GOOS == "windows" && len(s) >= 3 && s[0] == '/' && s[2] == ':' {
		candidate = s[1:]
	} else if !filepath.IsAbs(s) && !(runtime.GOOS == "windows" && len(s) >= 2 && s[1] == ':') {
		candidate = filepath.Join(baseDir, s)
	}
	absPath, err := filepath.Abs(candidate)
	if err != nil {
		return "", false, false
	}
	info, err := os.Stat(absPath)
	if err != nil || !info.IsDir() {
		return "", false, false
	}
	slashed := filepath.ToSlash(absPath)
	if runtime.GOOS == "windows" && len(slashed) >= 2 && slashed[1] == ':' {
		slashed = "/" + strings.ToUpper(slashed[:1]) + slashed[1:]
	} else if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	if len(slashed) > 1 {
		slashed = strings.TrimRight(slashed, "/")
	}
	return slashed, origSlash == slashed, true
}

type rateLimiter struct {
	mu       sync.Mutex
	failures []time.Time
}

func (rl *rateLimiter) allow() bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	cutoff := time.Now().Add(-30 * time.Second)
	kept := rl.failures[:0]
	for _, t := range rl.failures {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	rl.failures = kept
	return len(rl.failures) < 8
}

func (rl *rateLimiter) recordFailure() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.failures = append(rl.failures, time.Now())
}

func derivePasswordHash(password string, salt []byte) []byte {
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(password))
	sum := h.Sum(nil)
	buf := make([]byte, 0, len(sum)+len(salt))
	for i := 1; i < hashIterations; i++ {
		buf = append(buf[:0], sum...)
		buf = append(buf, salt...)
		next := sha256.Sum256(buf)
		sum = next[:]
	}
	return sum
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func initState(statePath, listenAddr string, upstreamPort int, codeBin, defaultFolder string, syncSettings bool) error {
	pwBytes, err := io.ReadAll(os.Stdin)
	if err != nil {
		return fmt.Errorf("read password from stdin: %w", err)
	}
	password := strings.TrimRight(string(pwBytes), "\r\n")
	if password == "" {
		return fmt.Errorf("empty password on stdin")
	}

	var st GateState
	if raw, err := os.ReadFile(statePath); err == nil {
		_ = json.Unmarshal(raw, &st)
	}
	if st.InternalToken == "" {
		if st.InternalToken, err = randomHex(16); err != nil {
			return err
		}
	}
	if st.SessionKeyHex == "" {
		if st.SessionKeyHex, err = randomHex(32); err != nil {
			return err
		}
	}
	saltHex, err := randomHex(16)
	if err != nil {
		return err
	}
	salt, _ := hex.DecodeString(saltHex)
	hash := derivePasswordHash(password, salt)

	st.ListenAddr = listenAddr
	st.UpstreamPort = upstreamPort
	st.CodeTunnelBin = codeBin
	st.DefaultFolder = defaultFolder
	st.SyncSettings = syncSettings
	st.PasswordSaltHex = saltHex
	st.PasswordHashHex = hex.EncodeToString(hash)

	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		return err
	}
	out, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(statePath, out, 0o600)
}

func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	proto := r.Header.Get("X-Forwarded-Proto")
	if idx := strings.IndexByte(proto, ','); idx >= 0 {
		proto = proto[:idx]
	}
	return strings.EqualFold(strings.TrimSpace(proto), "https")
}

func sanitizeNext(next string) string {
	next = strings.TrimSpace(next)
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, loginPath) {
		return "/"
	}
	return next
}

func signSession(sessionKey []byte, pwHashHex string, exp int64) string {
	expStr := strconv.FormatInt(exp, 10)
	mac := hmac.New(sha256.New, sessionKey)
	mac.Write([]byte("v1|"))
	mac.Write([]byte(pwHashHex))
	mac.Write([]byte("|"))
	mac.Write([]byte(expStr))
	return expStr + "." + hex.EncodeToString(mac.Sum(nil))
}

func verifySession(val string, sessionKey []byte, pwHashHex string) bool {
	parts := strings.SplitN(val, ".", 2)
	if len(parts) != 2 {
		return false
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	expected := signSession(sessionKey, pwHashHex, exp)
	return subtle.ConstantTimeCompare([]byte(val), []byte(expected)) == 1
}

func renderLoginPage(w http.ResponseWriter, status int, folderLabel, nextPath, errMsg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(status)
	errBlock := ""
	if errMsg != "" {
		errBlock = `<div class="err">` + html.EscapeString(errMsg) + `</div>`
	}
	page := `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>VS Code Web</title><style>` +
		`*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#1e1e1e;color:#ccc;font-family:system-ui,-apple-system,sans-serif}` +
		`.card{width:100%;max-width:360px;margin:16px;padding:28px 24px;background:#252526;border:1px solid #3c3c3c;border-radius:8px;box-shadow:0 8px 28px rgba(0,0,0,.45)}` +
		`h1{margin:0 0 6px;font-size:18px;color:#fff}p{margin:0 0 18px;font-size:13px;color:#9d9d9d;word-break:break-all}` +
		`.err{margin-bottom:14px;padding:9px 11px;border-radius:4px;background:rgba(244,71,71,.15);border:1px solid #f44747;color:#ff8e8e;font-size:13px}` +
		`input[type=password]{width:100%;padding:10px 12px;margin-bottom:14px;background:#3c3c3c;border:1px solid #555;border-radius:4px;color:#fff;font-size:14px;outline:none}` +
		`input[type=password]:focus{border-color:#007acc}button{width:100%;padding:10px 14px;background:#0e639c;border:none;border-radius:4px;color:#fff;font-size:14px;font-weight:600;cursor:pointer}button:hover{background:#1177bb}` +
		`</style></head><body><form class="card" method="POST" action="` + loginPath + `"><h1>VS Code Web</h1><p>` + html.EscapeString(folderLabel) + `</p>` + errBlock +
		`<input type="hidden" name="next" value="` + html.EscapeString(sanitizeNext(nextPath)) + `">` +
		`<input type="password" name="password" placeholder="Password" autofocus required autocomplete="current-password">` +
		`<button type="submit">Sign in</button></form></body></html>`
	_, _ = io.WriteString(w, page)
}

type bytesPool struct{ pool sync.Pool }

func newBytesPool(size int) *bytesPool {
	return &bytesPool{pool: sync.Pool{New: func() any { b := make([]byte, size); return &b }}}
}
func (bp *bytesPool) Get() []byte  { return *(bp.pool.Get().(*[]byte)) }
func (bp *bytesPool) Put(b []byte) { bp.pool.Put(&b) }

var gzipPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.DefaultCompression)
		return w
	},
}

func isCompressibleContentType(ct string) bool {
	ct = strings.ToLower(ct)
	for _, p := range []string{"text/javascript", "application/javascript", "text/css", "text/html", "application/json", "image/svg+xml", "application/wasm"} {
		if strings.HasPrefix(ct, p) {
			return true
		}
	}
	return false
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	wroteHeader bool
	compressing bool
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.wroteHeader {
		return
	}
	g.wroteHeader = true
	if code == http.StatusOK && g.Header().Get("Content-Encoding") == "" && isCompressibleContentType(g.Header().Get("Content-Type")) {
		g.compressing = true
		g.Header().Del("Content-Length")
		g.Header().Set("Content-Encoding", "gzip")
		g.Header().Add("Vary", "Accept-Encoding")
		gz := gzipPool.Get().(*gzip.Writer)
		gz.Reset(g.ResponseWriter)
		g.gz = gz
	}
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponseWriter) Write(b []byte) (int, error) {
	if !g.wroteHeader {
		g.WriteHeader(http.StatusOK)
	}
	if g.compressing {
		return g.gz.Write(b)
	}
	return g.ResponseWriter.Write(b)
}

func (g *gzipResponseWriter) Flush() {
	if !g.compressing {
		if fl, ok := g.ResponseWriter.(http.Flusher); ok {
			fl.Flush()
		}
	}
}

func (g *gzipResponseWriter) Close() {
	if g.gz != nil {
		_ = g.gz.Close()
		g.gz.Reset(io.Discard)
		gzipPool.Put(g.gz)
		g.gz = nil
	}
}

// --- RAM pre-compressed static asset cache (/stable-<40hex>/static/...) ---

type cachedAsset struct {
	raw, gzipped []byte
	contentType  string
	etag         string
}

type staticAssetCache struct {
	serveWebRoot string
	entries      sync.Map
}

func newStaticAssetCache() *staticAssetCache {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	c := &staticAssetCache{serveWebRoot: filepath.Join(home, ".vscode", "cli", "serve-web")}
	go c.prewarm()
	return c
}

func isHex40(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < 40; i++ {
		ch := s[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return false
		}
	}
	return true
}

func (c *staticAssetCache) prewarm() {
	entries, err := os.ReadDir(c.serveWebRoot)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if !ent.IsDir() || !isHex40(ent.Name()) {
			continue
		}
		for _, rel := range []string{"out/nls.messages.js", "out/vs/code/browser/workbench/workbench.css", "out/vs/code/browser/workbench/workbench.js"} {
			_, _ = c.load(ent.Name(), rel)
		}
	}
}

func (c *staticAssetCache) load(commit, relSlash string) (*cachedAsset, bool) {
	if c == nil {
		return nil, false
	}
	key := commit + "/" + relSlash
	if v, ok := c.entries.Load(key); ok {
		return v.(*cachedAsset), true
	}
	commitDir := filepath.Join(c.serveWebRoot, commit)
	fullPath := filepath.Clean(filepath.Join(commitDir, filepath.FromSlash(relSlash)))
	relCheck, err := filepath.Rel(commitDir, fullPath)
	if err != nil || strings.HasPrefix(relCheck, "..") || filepath.IsAbs(relCheck) {
		return nil, false
	}
	info, err := os.Stat(fullPath)
	if err != nil || info.IsDir() || info.Size() > 64*1024*1024 {
		return nil, false
	}
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, false
	}
	ct := detectContentType(relSlash, raw)
	var gz []byte
	if isCompressibleContentType(ct) && len(raw) >= 256 {
		var buf bytes.Buffer
		lvl := gzip.DefaultCompression
		if len(raw) > 512*1024 {
			lvl = gzip.BestCompression
		}
		zw, _ := gzip.NewWriterLevel(&buf, lvl)
		_, _ = zw.Write(raw)
		_ = zw.Close()
		if buf.Len() < len(raw) {
			gz = buf.Bytes()
		}
	}
	a := &cachedAsset{raw: raw, gzipped: gz, contentType: ct, etag: `"` + commit[:16] + `"`}
	if len(raw) <= 32*1024*1024 {
		c.entries.Store(key, a)
	}
	return a, true
}

func detectContentType(relSlash string, raw []byte) string {
	switch strings.ToLower(filepath.Ext(relSlash)) {
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".json", ".map":
		return "application/json; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".wasm":
		return "application/wasm"
	case ".woff2":
		return "font/woff2"
	case ".ttf":
		return "font/ttf"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	}
	if ct := mime.TypeByExtension(filepath.Ext(relSlash)); ct != "" {
		return ct
	}
	return http.DetectContentType(raw)
}

func (c *staticAssetCache) tryServe(w http.ResponseWriter, r *http.Request) bool {
	if c == nil || (r.Method != http.MethodGet && r.Method != http.MethodHead) || !strings.HasPrefix(r.URL.Path, "/stable-") {
		return false
	}
	rest := r.URL.Path[len("/stable-"):]
	if len(rest) <= 40+len("/static/") || !isHex40(rest[:40]) || !strings.HasPrefix(rest[40:], "/static/") {
		return false
	}
	commit, relSlash := rest[:40], rest[40+len("/static/"):]
	if relSlash == "" || strings.Contains(relSlash, "..") {
		return false
	}
	etag := `"` + commit[:16] + `"`
	if strings.Contains(r.Header.Get("If-None-Match"), commit[:16]) {
		w.Header().Set("ETag", etag)
		w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
		w.WriteHeader(http.StatusNotModified)
		return true
	}
	a, ok := c.load(commit, relSlash)
	if !ok {
		return false
	}
	w.Header().Set("Content-Type", a.contentType)
	w.Header().Set("ETag", a.etag)
	w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
	if len(a.gzipped) > 0 && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Vary", "Accept-Encoding")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(a.gzipped)
		}
		return true
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(a.raw)
	}
	return true
}

// --- Desktop VS Code settings, keybindings, and snippets sync ---

var nonceRe = regexp.MustCompile(`<script nonce="([^"]+)">`)

func desktopCodeUserDir() string {
	cfgDir, err := os.UserConfigDir()
	if err != nil || cfgDir == "" {
		return ""
	}
	return filepath.Join(cfgDir, "Code", "User")
}

func stripJSONC(src []byte) []byte {
	out := make([]byte, 0, len(src))
	inStr, esc := false, false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inStr {
			out = append(out, c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out = append(out, c)
			continue
		}
		if c == '/' && i+1 < len(src) {
			if src[i+1] == '/' {
				for i += 2; i < len(src) && src[i] != '\n'; i++ {
				}
				if i < len(src) {
					out = append(out, '\n')
				}
				continue
			}
			if src[i+1] == '*' {
				for i += 2; i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/'); i++ {
				}
				i++
				continue
			}
		}
		out = append(out, c)
	}
	clean := make([]byte, 0, len(out))
	inStr, esc = false, false
	for i := 0; i < len(out); i++ {
		c := out[i]
		if inStr {
			clean = append(clean, c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			clean = append(clean, c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(out) && (out[j] == ' ' || out[j] == '\t' || out[j] == '\r' || out[j] == '\n') {
				j++
			}
			if j < len(out) && (out[j] == '}' || out[j] == ']') {
				continue
			}
		}
		clean = append(clean, c)
	}
	return clean
}

func applyWebPerformanceOverrides(parsed map[string]any) {
	parsed["git.autoRepositoryDetection"] = "openEditors"
	parsed["git.autofetch"] = false
	wEx, _ := parsed["files.watcherExclude"].(map[string]any)
	if wEx == nil {
		wEx = make(map[string]any)
	}
	for _, p := range []string{"**/.git/objects/**", "**/.git/subtree-cache/**", "**/node_modules/**", "**/target/**"} {
		if _, ok := wEx[p]; !ok {
			wEx[p] = true
		}
	}
	parsed["files.watcherExclude"] = wEx
}

func injectClientEnhancements(htmlBody []byte, syncSettings, forceResync bool) []byte {
	m := nonceRe.FindSubmatch(htmlBody)
	if len(m) < 2 {
		return htmlBody
	}
	nonce := string(m[1])

	var idbBody string
	if syncSettings {
		userDir := desktopCodeUserDir()
		home, _ := os.UserHomeDir()
		files := make(map[string]string)
		var defaultsJSON []byte

		if userDir != "" {
			if raw, err := os.ReadFile(filepath.Join(userDir, "settings.json")); err == nil && len(raw) > 0 {
				webBytes := raw
				var parsed map[string]any
				if json.Unmarshal(stripJSONC(raw), &parsed) == nil && len(parsed) > 0 {
					applyWebPerformanceOverrides(parsed)
					defaultsJSON, _ = json.Marshal(parsed)
					if pretty, err := json.MarshalIndent(parsed, "", "  "); err == nil {
						webBytes = pretty
					}
				}
				files["/User/settings.json"] = string(webBytes)
				if home != "" {
					mDir := filepath.Join(home, ".vscode-server", "data", "Machine")
					mPath := filepath.Join(mDir, "settings.json")
					if cur, err := os.ReadFile(mPath); err != nil || !bytes.Equal(cur, webBytes) {
						if os.MkdirAll(mDir, 0o700) == nil {
							_ = os.WriteFile(mPath, webBytes, 0o600)
						}
					}
				}
			}
			if kb, err := os.ReadFile(filepath.Join(userDir, "keybindings.json")); err == nil && len(kb) > 0 {
				files["/User/keybindings.json"] = string(kb)
			}
			if ents, err := os.ReadDir(filepath.Join(userDir, "snippets")); err == nil {
				for _, e := range ents {
					if !e.IsDir() {
						if b, err := os.ReadFile(filepath.Join(userDir, "snippets", e.Name())); err == nil {
							files["/User/snippets/"+e.Name()] = string(b)
						}
					}
				}
			}
		}

		if len(defaultsJSON) > 0 {
			const metaPrefix = `<meta id="vscode-workbench-web-configuration" data-settings="{`
			if idx := bytes.Index(htmlBody, []byte(metaPrefix)); idx >= 0 {
				attr := `&quot;configurationDefaults&quot;:` + html.EscapeString(string(defaultsJSON)) + `,`
				pos := idx + len(metaPrefix)
				htmlBody = append(htmlBody[:pos], append([]byte(attr), htmlBody[pos:]...)...)
			}
		}

		if len(files) > 0 {
			keys := make([]string, 0, len(files))
			for k := range files {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			h := sha256.New()
			for _, k := range keys {
				h.Write([]byte(k + "\x00" + files[k] + "\x00"))
			}
			hash := hex.EncodeToString(h.Sum(nil))[:16]
			fJSON, _ := json.Marshal(files)
			fBool := "false"
			if forceResync {
				fBool = "true"
			}
			idbBody = `var H="` + hash + `",F=` + fBool + `,K="__portal_vscode_userdata_hash";` +
				`var doSync=true;try{if(!F&&localStorage.getItem(K)===H)doSync=false;}catch(e){}` +
				`if(doSync){var files=` + string(fJSON) + `;` +
				`function wf(db){try{if(!db.objectStoreNames.contains("vscode-userdata-store")){db.close();return;}` +
				`var tx=db.transaction("vscode-userdata-store","readwrite"),st=tx.objectStore("vscode-userdata-store"),enc=new TextEncoder();` +
				`Object.keys(files).forEach(function(p){st.put(enc.encode(files[p]),p);});` +
				`tx.oncomplete=function(){try{localStorage.setItem(K,H);}catch(e){}db.close();};tx.onerror=function(){db.close();};}catch(e){try{db.close();}catch(_){}}}` +
				`try{var r=indexedDB.open("vscode-web-db");` +
				`r.onupgradeneeded=function(e){if(e.oldVersion===0){e.target.transaction.abort();e.target.result.close();` +
				`var r3=indexedDB.open("vscode-web-db",3);` +
				`r3.onupgradeneeded=function(e3){var d=e3.target.result;["vscode-userdata-store","vscode-logs-store","vscode-filehandles-store"].forEach(function(s){if(!d.objectStoreNames.contains(s))d.createObjectStore(s);});};` +
				`r3.onsuccess=function(e3){wf(e3.target.result);};}};` +
				`r.onsuccess=function(e){wf(e3.target.result);};}catch(e){}}`
		}
	}

	script := `<script nonce="` + nonce + `">(function(){` +
		`setInterval(function(){if(document.visibilityState==="visible")fetch("` + pingPath + `",{cache:"no-store",keepalive:true}).catch(function(){});},25000);` +
		idbBody + `})();</script>`

	const anchor = "<!-- Startup (do not modify order of script tags!) -->"
	if idx := bytes.Index(htmlBody, []byte(anchor)); idx >= 0 {
		return append(htmlBody[:idx], append([]byte(script+"\n\t"), htmlBody[idx:]...)...)
	}
	return htmlBody
}

func waitForTCP(addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for %s", addr)
}

func main() {
	statePath := flag.String("state", "", "Path to state.json")
	initMode := flag.Bool("init-stdin", false, "Initialize state.json reading password from stdin")
	listenAddr := flag.String("listen", "127.0.0.1:18443", "Loopback listen address")
	upstreamPort := flag.Int("upstream-port", 18444, "Loopback port for code serve-web")
	codeBin := flag.String("code-bin", "code-tunnel", "Path to code-tunnel or code binary")
	defaultFolder := flag.String("default-folder", ".", "Default workspace root folder")
	syncSettings := flag.Bool("sync-settings", true, "Sync Desktop VS Code settings, keybindings, and snippets")
	flag.Parse()

	if *statePath == "" {
		log.Fatal("--state is required")
	}
	if *initMode {
		absFolder, err := filepath.Abs(*defaultFolder)
		if err != nil {
			log.Fatalf("resolve default-folder: %v", err)
		}
		if err := initState(*statePath, *listenAddr, *upstreamPort, *codeBin, absFolder, *syncSettings); err != nil {
			log.Fatalf("init failed: %v", err)
		}
		return
	}

	raw, err := os.ReadFile(*statePath)
	if err != nil {
		log.Fatalf("read state: %v", err)
	}
	var st GateState
	if err := json.Unmarshal(raw, &st); err != nil {
		log.Fatalf("parse state: %v", err)
	}
	sessionKey, _ := hex.DecodeString(st.SessionKeyHex)
	pwSalt, _ := hex.DecodeString(st.PasswordSaltHex)
	pwHash, _ := hex.DecodeString(st.PasswordHashHex)
	if len(sessionKey) < 32 || len(pwSalt) < 8 || len(pwHash) != sha256.Size {
		log.Fatal("invalid cryptographic state in state.json")
	}

	tokenFile := filepath.Join(filepath.Dir(*statePath), "vscode-internal.token")
	if err := os.WriteFile(tokenFile, []byte(st.InternalToken), 0o600); err != nil {
		log.Fatalf("write token file: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	upstreamAddr := fmt.Sprintf("127.0.0.1:%d", st.UpstreamPort)
	codeCmd := exec.CommandContext(ctx, st.CodeTunnelBin,
		"serve-web", "--host", "127.0.0.1", "--port", strconv.Itoa(st.UpstreamPort),
		"--accept-server-license-terms", "--default-folder", st.DefaultFolder,
		"--connection-token-file", tokenFile, "--disable-telemetry",
	)
	codeCmd.Stdout, codeCmd.Stderr = os.Stdout, os.Stderr
	if err := codeCmd.Start(); err != nil {
		log.Fatalf("start code serve-web: %v", err)
	}
	go func() {
		if err := codeCmd.Wait(); err != nil && ctx.Err() == nil {
			log.Printf("code serve-web exited: %v", err)
			stop()
		}
	}()
	if err := waitForTCP(upstreamAddr, 20*time.Second); err != nil {
		log.Fatalf("upstream not ready: %v", err)
	}

	baseFolderURIPath, _, ok := resolveFolderURIPath(st.DefaultFolder, st.DefaultFolder)
	if !ok {
		log.Fatalf("invalid default_folder: %s", st.DefaultFolder)
	}
	baseFolderAttr := "&quot;path&quot;:&quot;" + html.EscapeString(baseFolderURIPath) + "&quot;"

	targetURL, _ := url.Parse("http://" + upstreamAddr)
	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	proxy.FlushInterval = -1
	proxy.BufferPool = newBytesPool(64 * 1024)
	proxy.Transport = &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
			conn, err := d.DialContext(ctx, network, addr)
			if tc, ok := conn.(*net.TCPConn); err == nil && ok {
				_ = tc.SetNoDelay(true)
			}
			return conn, err
		},
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       120 * time.Second,
		DisableCompression:    true,
		WriteBufferSize:       64 * 1024,
		ReadBufferSize:        64 * 1024,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	origDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		origHost := req.Host
		origDirector(req)
		req.Host = origHost
		kept := []string{"vscode-tkn=" + st.InternalToken}
		for _, c := range req.Cookies() {
			if c.Name != authCookieName && c.Name != "vscode-tkn" {
				kept = append(kept, c.Name+"="+c.Value)
			}
		}
		req.Header.Set("Cookie", strings.Join(kept, "; "))
		if req.Header.Get("Upgrade") == "" {
			req.Header.Del("Accept-Encoding")
		}
	}
	proxy.ModifyResponse = func(resp *http.Response) error {
		if resp.StatusCode == http.StatusSwitchingProtocols || resp.Request == nil {
			return nil
		}
		resp.Header.Del("Keep-Alive")
		if resp.StatusCode == http.StatusOK && strings.Contains(resp.Request.URL.Path, "/static/") {
			resp.Header.Set("Cache-Control", "private, max-age=31536000, immutable")
		}
		https := isHTTPS(resp.Request)
		host := resp.Request.Host
		httpOrigin, httpsOrigin := "http://"+host, "https://"+host
		if https && host != "" {
			if vals := resp.Header.Values("Content-Security-Policy"); len(vals) > 0 {
				resp.Header.Del("Content-Security-Policy")
				for _, v := range vals {
					resp.Header.Add("Content-Security-Policy", strings.ReplaceAll(v, httpOrigin, httpsOrigin))
				}
			}
		}
		if resp.StatusCode == http.StatusOK && strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") && resp.Header.Get("Content-Encoding") == "" {
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				return err
			}
			replaced := body
			if https && host != "" {
				replaced = bytes.ReplaceAll(replaced, []byte(httpOrigin), []byte(httpsOrigin))
			}
			if wantURI, _ := resp.Request.Context().Value(folderCtxKey{}).(string); wantURI != "" && wantURI != baseFolderURIPath {
				wantAttr := "&quot;path&quot;:&quot;" + html.EscapeString(wantURI) + "&quot;"
				replaced = bytes.ReplaceAll(replaced, []byte(baseFolderAttr), []byte(wantAttr))
			}
			replaced = bytes.ReplaceAll(replaced,
				[]byte("vscode-startup-fallback-reveal 0s linear 10s forwards"),
				[]byte("vscode-startup-fallback-reveal 0s linear 90s forwards"),
			)
			replaced = injectClientEnhancements(replaced, st.SyncSettings, resp.Request.URL.Query().Get("resync") == "1")
			resp.Body = io.NopCloser(bytes.NewReader(replaced))
			resp.ContentLength = int64(len(replaced))
			resp.TransferEncoding = nil
			resp.Header.Del("Transfer-Encoding")
			resp.Header.Set("Content-Length", strconv.Itoa(len(replaced)))
		}
		return nil
	}

	assetCache := newStaticAssetCache()
	limiter := &rateLimiter{}
	makeHandler := func(listenerFolder string) http.Handler {
		listenerURI, _, ok := resolveFolderURIPath(listenerFolder, st.DefaultFolder)
		if !ok {
			log.Fatalf("invalid listener folder: %s", listenerFolder)
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == pingPath {
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if r.URL.Path == logoutPath {
				http.SetCookie(w, &http.Cookie{Name: authCookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: isHTTPS(r), SameSite: http.SameSiteLaxMode})
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
			if r.URL.Path == loginPath && r.Method == http.MethodPost {
				if !limiter.allow() {
					renderLoginPage(w, http.StatusTooManyRequests, listenerFolder, "/", "Too many attempts. Try again in 30 seconds.")
					return
				}
				r.Body = http.MaxBytesReader(w, r.Body, 8192)
				if r.ParseForm() != nil {
					renderLoginPage(w, http.StatusBadRequest, listenerFolder, "/", "Invalid request.")
					return
				}
				next := sanitizeNext(r.PostFormValue("next"))
				if subtle.ConstantTimeCompare(derivePasswordHash(r.PostFormValue("password"), pwSalt), pwHash) != 1 {
					limiter.recordFailure()
					renderLoginPage(w, http.StatusUnauthorized, listenerFolder, next, "Incorrect password.")
					return
				}
				exp := time.Now().Add(sessionTTL).Unix()
				http.SetCookie(w, &http.Cookie{Name: authCookieName, Value: signSession(sessionKey, st.PasswordHashHex, exp), Path: "/", MaxAge: int(sessionTTL.Seconds()), HttpOnly: true, Secure: isHTTPS(r), SameSite: http.SameSiteLaxMode})
				http.Redirect(w, r, next, http.StatusSeeOther)
				return
			}
			if c, err := r.Cookie(authCookieName); err != nil || !verifySession(c.Value, sessionKey, st.PasswordHashHex) {
				if r.Header.Get("Upgrade") == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead) && (r.URL.Path == "/" || strings.Contains(r.Header.Get("Accept"), "text/html")) {
					renderLoginPage(w, http.StatusUnauthorized, listenerFolder, r.URL.RequestURI(), "")
					return
				}
				w.Header().Set("Cache-Control", "no-store")
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
			if assetCache.tryServe(w, r) {
				return
			}
			effectiveURI := listenerURI
			if r.Header.Get("Upgrade") == "" && (r.URL.Path == "/" || r.URL.Path == "") {
				if qf := r.URL.Query().Get("folder"); qf != "" {
					if resolved, canonical, valid := resolveFolderURIPath(qf, st.DefaultFolder); valid {
						if !canonical {
							q := r.URL.Query()
							q.Set("folder", resolved)
							http.Redirect(w, r, "/?"+q.Encode(), http.StatusFound)
							return
						}
						effectiveURI = resolved
					}
				}
			}
			r = r.WithContext(context.WithValue(r.Context(), folderCtxKey{}, effectiveURI))
			if r.Header.Get("Upgrade") == "" && r.Method != http.MethodHead && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				gw := &gzipResponseWriter{ResponseWriter: w}
				defer gw.Close()
				proxy.ServeHTTP(gw, r)
				return
			}
			proxy.ServeHTTP(w, r)
		})
	}

	listeners := append([]FolderListener{{ListenAddr: st.ListenAddr, DefaultFolder: st.DefaultFolder}}, st.ExtraListeners...)
	servers := make([]*http.Server, 0, len(listeners))
	errCh := make(chan error, len(listeners))
	for _, fl := range listeners {
		srv := &http.Server{Addr: fl.ListenAddr, Handler: makeHandler(fl.DefaultFolder), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, srv)
		log.Printf("vscode-gate listening on http://%s (folder=%s)", fl.ListenAddr, fl.DefaultFolder)
		go func(s *http.Server) {
			if err := s.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				errCh <- err
			}
		}(srv)
	}
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, s := range servers {
			_ = s.Shutdown(shutCtx)
		}
	case err := <-errCh:
		log.Fatalf("listen error: %v", err)
	}
}
```

## Initialization and Multi-Workspace Configuration

Initialize `state.json` by piping the password over stdin:

```sh
# Linux / macOS
(umask 077 && mkdir -p "$STATE_DIR/gate" && cd "$STATE_DIR/gate" && go build -o "$STATE_DIR/vscode-gate" .)
printf '%s' "$PASSWORD" | "$STATE_DIR/vscode-gate" \
  --state "$STATE_DIR/state.json" \
  --init-stdin \
  --listen 127.0.0.1:18443 \
  --upstream-port 18444 \
  --code-bin "$(command -v code-tunnel || command -v code)" \
  --default-folder /absolute/workspace/path
```

To expose a second dedicated Portal URL rooted at a subdirectory without starting a second `code serve-web` server, add an `extra_listeners` entry to `state.json`, restart `vscode-gate`, and point a second `portal expose` tunnel at `127.0.0.1:18453`:

```json
"extra_listeners": [
  {
    "listen_addr": "127.0.0.1:18453",
    "default_folder": "/absolute/workspace/path/subproject"
  }
]
```
