package main

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"fmt"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const embeddedFrontendRoot = "dist/app"

type frontendAsset struct {
	contentType string
	data        []byte
	gzipData    []byte
}

func resolveFrontendFS(frontendDir string) (fs.FS, *os.Root, error) {
	frontendDir = strings.TrimSpace(frontendDir)
	var frontendFS fs.FS
	var frontendRoot *os.Root
	frontendSource := "embedded frontend"

	if frontendDir == "" {
		var err error
		frontendFS, err = fs.Sub(embeddedDistFS, embeddedFrontendRoot)
		if err != nil {
			return nil, nil, fmt.Errorf("open embedded frontend: %w", err)
		}
	} else {
		absDir, err := filepath.Abs(frontendDir)
		if err != nil {
			return nil, nil, fmt.Errorf("resolve frontend directory %q: %w", frontendDir, err)
		}
		frontendRoot, err = os.OpenRoot(absDir)
		if err != nil {
			return nil, nil, fmt.Errorf("open frontend directory %q: %w", absDir, err)
		}
		frontendFS = frontendRoot.FS()
		frontendSource = fmt.Sprintf("frontend directory %q", absDir)
	}

	entry, err := fs.Stat(frontendFS, "index.html")
	if err != nil {
		if frontendRoot != nil {
			_ = frontendRoot.Close()
		}
		if frontendDir == "" {
			return nil, nil, fmt.Errorf("embedded frontend is missing index.html; run 'make build-frontend' first: %w", err)
		}
		return nil, nil, fmt.Errorf("%s requires index.html: %w", frontendSource, err)
	}
	if !entry.Mode().IsRegular() {
		if frontendRoot != nil {
			_ = frontendRoot.Close()
		}
		return nil, nil, fmt.Errorf("%s requires a regular index.html", frontendSource)
	}
	return frontendFS, frontendRoot, nil
}

func isServeFrontendReservedPath(requestPath string) bool {
	for _, prefix := range types.ReservedRootPrefixes {
		if requestPath == prefix || strings.HasPrefix(requestPath, prefix+"/") {
			return true
		}
	}
	return false
}

func loadServeFrontendAssetWithFallback(api *RelayAPI, assetPath string) (*frontendAsset, string, error) {
	asset, err := api.loadFrontendAsset(assetPath)
	if err == nil {
		return asset, assetPath, nil
	}
	if assetPath == "index.html" || mime.TypeByExtension(path.Ext(assetPath)) != "" {
		return nil, assetPath, err
	}
	fallback, fallbackErr := api.loadFrontendAsset("index.html")
	if fallbackErr != nil {
		return nil, assetPath, fallbackErr
	}
	return fallback, "index.html", nil
}

func selectServeFrontendBody(w http.ResponseWriter, r *http.Request, asset *frontendAsset) []byte {
	data := asset.data
	if len(asset.gzipData) == 0 {
		return data
	}
	w.Header().Add("Vary", "Accept-Encoding")
	for value := range strings.SplitSeq(r.Header.Get("Accept-Encoding"), ",") {
		encoding, _, _ := strings.Cut(value, ";")
		if strings.EqualFold(strings.TrimSpace(encoding), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			return asset.gzipData
		}
	}
	return data
}

func (api *RelayAPI) serveFrontend(w http.ResponseWriter, r *http.Request) {
	requestPath := path.Clean("/" + strings.TrimSpace(r.URL.Path))
	if isServeFrontendReservedPath(requestPath) {
		utils.WriteAPIError(w, http.StatusNotFound, types.APIErrorCodeNotFound, "not found")
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", http.MethodGet+", "+http.MethodHead)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	assetPath := cmp.Or(strings.TrimPrefix(requestPath, "/"), "index.html")
	asset, assetPath, err := loadServeFrontendAssetWithFallback(api, assetPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Content-Type", asset.contentType)
	data := selectServeFrontendBody(w, r, asset)
	if assetPath == "index.html" {
		w.Header().Set("Cache-Control", "no-cache, must-revalidate")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=3600")
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

func gzipLoadFrontendAssetData(data []byte) ([]byte, error) {
	var compressed bytes.Buffer
	writer, err := gzip.NewWriterLevel(&compressed, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := writer.Write(data); err != nil {
		_ = writer.Close()
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return compressed.Bytes(), nil
}

func (api *RelayAPI) loadFrontendAsset(assetPath string) (*frontendAsset, error) {
	if api.frontendCacheEnabled {
		if cached, ok := api.frontendCache.Load(assetPath); ok {
			return cached.(*frontendAsset), nil
		}
	}

	data, err := fs.ReadFile(api.frontendFS, assetPath)
	if err != nil {
		return nil, err
	}
	contentType := mime.TypeByExtension(path.Ext(assetPath))
	contentType = cmp.Or(contentType, http.DetectContentType(data))
	asset := &frontendAsset{contentType: contentType, data: data}
	compressible := strings.HasPrefix(contentType, "text/") ||
		strings.HasPrefix(contentType, "application/javascript") ||
		strings.HasPrefix(contentType, "application/json") ||
		strings.HasPrefix(contentType, "application/wasm") ||
		strings.HasPrefix(contentType, "application/xml") ||
		strings.HasPrefix(contentType, "image/svg+xml")
	if len(data) >= 1024 && compressible {
		compressed, err := gzipLoadFrontendAssetData(data)
		if err != nil {
			return nil, err
		}
		asset.gzipData = compressed
	}
	if !api.frontendCacheEnabled {
		return asset, nil
	}
	actual, _ := api.frontendCache.LoadOrStore(assetPath, asset)
	return actual.(*frontendAsset), nil
}
