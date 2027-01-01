package utils

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/types"
)

func TestWriteAPIDataAndDecodeEnvelope(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	WriteAPIData(rec, http.StatusCreated, map[string]string{"status": "ok"})

	if rec.Code != http.StatusCreated {
		t.Fatalf("WriteAPIData() status = %d, want %d", rec.Code, http.StatusCreated)
	}

	var envelope types.APIEnvelope[map[string]string]
	if err := json.NewDecoder(rec.Body).Decode(&envelope); err != nil {
		t.Fatalf("json.Decode() error = %v", err)
	}
	if !envelope.OK || envelope.Data["status"] != "ok" {
		t.Fatalf("decoded envelope = %+v, want ok envelope", envelope)
	}
}

func TestDecodeAPIRequestError(t *testing.T) {
	t.Parallel()

	resp := &http.Response{
		StatusCode: http.StatusForbidden,
		Body:       io.NopCloser(strings.NewReader(`{"ok":false,"error":{"code":"unauthorized","message":"denied"}}`)),
	}

	err := DecodeAPIRequestError(resp)
	var apiErr *types.APIRequestError
	if !errors.As(err, &apiErr) {
		t.Fatalf("DecodeAPIRequestError() error = %T, want *types.APIRequestError", err)
	}
	if apiErr.StatusCode != http.StatusForbidden || apiErr.Code != "unauthorized" || apiErr.Message != "denied" {
		t.Fatalf("DecodeAPIRequestError() = %+v, want status/code/message populated", apiErr)
	}
}

func TestDecodeJSONRequestWritesInvalidJSONError(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodPost, "/api", strings.NewReader("{"))
	rec := httptest.NewRecorder()

	if _, ok := DecodeJSONRequest[map[string]string](rec, req, 1024); ok {
		t.Fatal("DecodeJSONRequest() ok = true, want false")
	}

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("DecodeJSONRequest() status = %d, want %d", rec.Code, http.StatusBadRequest)
	}

	var envelope types.APIEnvelope[json.RawMessage]
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if envelope.OK || envelope.Error == nil || envelope.Error.Code != types.APIErrorCodeInvalidJSON {
		t.Fatalf("decoded envelope = %+v, want invalid_json error", envelope)
	}
}

func TestDecodeJSONRequestRejectsOversizedBody(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodPost, "/api", strings.NewReader(`{"value":"too large"}`))
	rec := httptest.NewRecorder()

	if _, ok := DecodeJSONRequest[map[string]string](rec, req, 8); ok {
		t.Fatal("DecodeJSONRequest() ok = true, want false")
	}
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("DecodeJSONRequest() status = %d, want %d", rec.Code, http.StatusRequestEntityTooLarge)
	}
}

func TestParseRetryAfterFractionalLimit(t *testing.T) {
	const limit = 1500 * time.Millisecond
	for raw, want := range map[string]time.Duration{"1": time.Second, "2": limit} {
		if got, ok := ParseRetryAfter(raw, time.Time{}, limit); !ok || got != want {
			t.Fatalf("ParseRetryAfter(%q) = %v, %v, want %v", raw, got, ok, want)
		}
	}
}

func TestDecodeAPIRequestErrorRetryAfter(t *testing.T) {
	farFuture := time.Now().Add(48 * time.Hour).UTC().Format(http.TimeFormat)
	for _, header := range []string{"7", time.Now().Add(7 * time.Second).UTC().Format(http.TimeFormat), farFuture, "", "bad", "-1", "99999999999999999999999999"} {
		checkRetryAfterHeader(t, header, farFuture)
	}
}

func checkRetryAfterHeader(t *testing.T, header, farFuture string) {
	t.Helper()
	response := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {header}}, Body: io.NopCloser(strings.NewReader("busy"))}
	apiErr, ok := errors.AsType[*types.APIRequestError](DecodeAPIRequestError(response))
	if !ok {
		t.Fatal("expected APIRequestError")
	}
	if !apiErr.IsRateLimited() {
		t.Fatal("non-JSON HTTP 429 lost its retryable status")
	}
	switch {
	case header == "7":
		if apiErr.RetryAfter != 7*time.Second {
			t.Fatalf("delta-seconds = %v", apiErr.RetryAfter)
		}
	case header == farFuture || header == "99999999999999999999999999":
		if apiErr.RetryAfter != MaxAPIRetryAfter {
			t.Fatalf("bounded header %q = %v, want %v", header, apiErr.RetryAfter, MaxAPIRetryAfter)
		}
	case strings.Contains(header, "GMT"):
		if apiErr.RetryAfter <= 5*time.Second || apiErr.RetryAfter > 7*time.Second {
			t.Fatalf("HTTP-date = %v", apiErr.RetryAfter)
		}
	case apiErr.RetryAfter != 0:
		t.Fatalf("invalid header %q = %v", header, apiErr.RetryAfter)
	}
}

func TestSignedJSONRoundTripAndTamperRejection(t *testing.T) {
	t.Parallel()

	type sample struct {
		Subject string `json:"sub"`
		Exp     int64  `json:"exp"`
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	token, err := EncodeSignedJSON(key, sample{Subject: "alice", Exp: 42})
	if err != nil {
		t.Fatalf("EncodeSignedJSON(): %v", err)
	}
	var got sample
	if err := DecodeSignedJSON(key, token, &got); err != nil {
		t.Fatalf("DecodeSignedJSON(): %v", err)
	}
	if got.Subject != "alice" || got.Exp != 42 {
		t.Fatalf("decoded = %+v", got)
	}
	for _, bad := range []string{"", "no-dot", token + "x", "x" + token, token + ".extra"} {
		if err := DecodeSignedJSON(key, bad, &got); err == nil {
			t.Fatalf("DecodeSignedJSON(%q) succeeded, want error", bad)
		}
	}
	if err := DecodeSignedJSON([]byte("wrong-key"), token, &got); err == nil {
		t.Fatal("DecodeSignedJSON(wrong key) succeeded, want error")
	}
}

func TestHTTPDoAPIPathRejectsOversizedDiscovery(t *testing.T) {
	t.Parallel()
	for _, encoding := range []string{"declared length", "chunked", "gzip"} {
		t.Run(encoding, func(t *testing.T) {
			server := serveOversizedDiscovery(encoding)
			defer server.Close()
			base, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			if err := HTTPDoAPIPath(context.Background(), server.Client(), base, http.MethodGet, types.PathDiscovery, nil, nil, nil); !errors.Is(err, ErrAPIResponseTooLarge) {
				t.Fatalf("response error = %v, want ErrAPIResponseTooLarge", err)
			}
		})
	}
}

func serveOversizedDiscovery(encoding string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch encoding {
		case "declared length":
			w.Header().Set("Content-Length", strconv.FormatInt(types.MaxDiscoveryResponseBytes+1, 10))
			w.WriteHeader(http.StatusOK)
		case "chunked":
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, strings.Repeat("x", int(types.MaxDiscoveryResponseBytes+1)))
		case "gzip":
			w.Header().Set("Content-Encoding", "gzip")
			writer := gzip.NewWriter(w)
			_, _ = io.WriteString(writer, strings.Repeat("x", int(types.MaxDiscoveryResponseBytes+1)))
			_ = writer.Close()
		}
	}))
}

func TestHTTPDoAPIPathAcceptsDiscoveryAtLimit(t *testing.T) {
	t.Parallel()

	const prefix = "{\"ok\":true,\"data\":{\"value\":\""
	const suffix = "\"}}"
	padding := int(types.MaxDiscoveryResponseBytes) - len(prefix) - len(suffix)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, prefix+strings.Repeat("x", padding)+suffix)
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	var data struct {
		Value string `json:"value"`
	}
	if err := HTTPDoAPIPath(context.Background(), server.Client(), base, http.MethodGet, types.PathDiscovery, nil, nil, &data); err != nil {
		t.Fatalf("HTTPDoAPIPath() error = %v, want success", err)
	}
	if len(data.Value) != padding {
		t.Fatalf("value size = %d, want %d", len(data.Value), padding)
	}
}
