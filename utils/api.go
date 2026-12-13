package utils

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gosuda/portal-tunnel/v2/types"
)

var errRequestBodyMustContainSingleJSON = errors.New("request body must contain a single JSON value")

const (
	maxAPIResponseBytes int64 = 4 << 20
	MaxAPIRetryAfter          = time.Hour
)

// ErrAPIResponseTooLarge reports that an API response exceeded its decoded-byte limit.
var ErrAPIResponseTooLarge = errors.New("api response too large")

// ErrInvalidSignedJSON reports that a signed JSON token failed syntax or HMAC verification.
var ErrInvalidSignedJSON = errors.New("invalid signed json")

type APIErrorResponse struct {
	Status  int
	Code    string
	Message string
}

func (resp APIErrorResponse) Write(w http.ResponseWriter) {
	WriteAPIError(w, resp.Status, resp.Code, resp.Message)
}

func WriteAPIData(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(types.APIEnvelope[any]{OK: true, Data: data})
}

func WriteAPIError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(types.APIEnvelope[any]{
		OK:    false,
		Error: &types.APIError{Code: code, Message: message},
	})
}

func MethodNotAllowedError() APIErrorResponse {
	return APIErrorResponse{
		Status:  http.StatusMethodNotAllowed,
		Code:    types.APIErrorCodeMethodNotAllowed,
		Message: "method not allowed",
	}
}

func InvalidRequestError(err error) APIErrorResponse {
	return APIErrorResponse{
		Status:  http.StatusBadRequest,
		Code:    types.APIErrorCodeInvalidRequest,
		Message: err.Error(),
	}
}

func RequireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	MethodNotAllowedError().Write(w)
	return false
}

// PublicURLForPath resolves a public absolute URL from request forwarding headers.
func PublicURLForPath(r *http.Request, path string) string {
	if r == nil {
		return ""
	}
	scheme, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	if scheme == "" {
		if r.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	host, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Host"), ",")
	host = strings.TrimSpace(host)
	host = cmp.Or(host, strings.TrimSpace(r.Host))
	if host == "" {
		return path
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return scheme + "://" + host + path
}

func ResolveAPIURL(baseURL *url.URL, path string) *url.URL {
	pathPart, rawQuery, _ := strings.Cut(path, "?")
	ref := &url.URL{Path: pathPart, RawQuery: rawQuery}
	if baseURL == nil {
		return ref
	}
	return baseURL.ResolveReference(ref)
}

func httpDo(ctx context.Context, client *http.Client, method, rawURL string, body io.Reader, headers http.Header) (*http.Response, error) {
	if client == nil {
		client = DefaultHTTPClient
	}

	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, err
	}
	for key, values := range headers {
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}
	return client.Do(req)
}

func HTTPDoAPIPath(ctx context.Context, client *http.Client, baseURL *url.URL, method, path string, payload any, headers http.Header, out any) error {
	body, reqHeaders, err := httpJSONRequest(payload, headers)
	if err != nil {
		return err
	}

	resp, err := httpDo(ctx, client, method, ResolveAPIURL(baseURL, path).String(), body, reqHeaders)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	return decodeAPIResponse(resp, path, out)
}

func decodeAPIResponse(resp *http.Response, path string, out any) error {
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return DecodeAPIRequestError(resp)
	}

	maxBytes := maxAPIResponseBytes
	if path == types.PathDiscovery {
		maxBytes = types.MaxDiscoveryResponseBytes
	}
	if resp.ContentLength > maxBytes {
		return fmt.Errorf("%w: limit %d bytes", ErrAPIResponseTooLarge, maxBytes)
	}
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if int64(len(respBody)) > maxBytes {
		return fmt.Errorf("%w: limit %d bytes", ErrAPIResponseTooLarge, maxBytes)
	}
	if err := decodeAPIData(respBody, out); err != nil {
		var apiErr *types.APIRequestError
		if errors.As(err, &apiErr) && apiErr.StatusCode == 0 {
			apiErr.StatusCode = resp.StatusCode
		}
		return err
	}
	return nil
}

func decodeAPIData(body []byte, out any) error {
	var envelope types.APIEnvelope[json.RawMessage]
	if err := json.Unmarshal(body, &envelope); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	if !envelope.OK {
		if envelope.Error == nil {
			return &types.APIRequestError{Message: "api response is not ok"}
		}
		return &types.APIRequestError{
			Code:    envelope.Error.Code,
			Message: envelope.Error.Message,
		}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(envelope.Data, out)
}

// ParseRetryAfter parses an HTTP Retry-After header (delta-seconds or HTTP-date)
// relative to now, bounding positive delays to maxDelay. It returns false when
// raw is empty or malformed.
func ParseRetryAfter(raw string, now time.Time, maxDelay time.Duration) (time.Duration, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || maxDelay <= 0 {
		return 0, false
	}
	if seconds, err := strconv.ParseUint(raw, 10, 64); err == nil || errors.Is(err, strconv.ErrRange) {
		maxSeconds := uint64(maxDelay / time.Second)
		if errors.Is(err, strconv.ErrRange) || seconds >= maxSeconds {
			return maxDelay, true
		}
		return time.Duration(seconds) * time.Second, true
	}
	if when, err := http.ParseTime(raw); err == nil {
		return min(maxDelay, max(0, when.Sub(now))), true
	}
	return 0, false
}

// EncodeSignedJSON serializes value as base64url(json) + "." + base64url(hmac_sha256(key, json)).
func EncodeSignedJSON(key []byte, value any) (string, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(signJSONPayload(key, payload)), nil
}

// DecodeSignedJSON verifies a token produced by EncodeSignedJSON and unmarshals the payload into dst.
func DecodeSignedJSON(key []byte, token string, dst any) error {
	encodedPayload, encodedMAC, ok := strings.Cut(token, ".")
	if !ok {
		return ErrInvalidSignedJSON
	}
	payload, err := base64.RawURLEncoding.DecodeString(encodedPayload)
	if err != nil {
		return ErrInvalidSignedJSON
	}
	mac, err := base64.RawURLEncoding.DecodeString(encodedMAC)
	if err != nil || !hmac.Equal(mac, signJSONPayload(key, payload)) {
		return ErrInvalidSignedJSON
	}
	return json.Unmarshal(payload, dst)
}

func signJSONPayload(key, payload []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(payload)
	return mac.Sum(nil)
}

func DecodeAPIRequestError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	apiErr := &types.APIRequestError{StatusCode: resp.StatusCode, Message: strings.TrimSpace(string(body))}
	if delay, ok := ParseRetryAfter(resp.Header.Get("Retry-After"), time.Now(), MaxAPIRetryAfter); ok {
		apiErr.RetryAfter = delay
	}
	var envelope types.APIEnvelope[json.RawMessage]
	if err := json.Unmarshal(body, &envelope); err == nil && !envelope.OK {
		if envelope.Error == nil {
			apiErr.Message = fmt.Sprintf("api request failed with status %d", resp.StatusCode)
		} else {
			apiErr.Code = envelope.Error.Code
			apiErr.Message = envelope.Error.Message
		}
	}
	return apiErr
}

func DecodeJSONRequest[T any](w http.ResponseWriter, r *http.Request, maxBytes int64) (T, bool) {
	dst, err := decodeJSONRequestBody[T](w, r, maxBytes)
	if err != nil {
		if writeRequestBodyTooLarge(w, err) {
			return dst, false
		}
		WriteAPIError(w, http.StatusBadRequest, types.APIErrorCodeInvalidJSON, err.Error())
		return dst, false
	}
	return dst, true
}

func DecodeJSONRequestAs[T any](w http.ResponseWriter, r *http.Request, maxBytes int64, invalid APIErrorResponse) (T, bool) {
	dst, err := decodeJSONRequestBody[T](w, r, maxBytes)
	if err != nil {
		if writeRequestBodyTooLarge(w, err) {
			return dst, false
		}
		invalid.Write(w)
		return dst, false
	}
	return dst, true
}

func decodeJSONRequestBody[T any](w http.ResponseWriter, r *http.Request, maxBytes int64) (T, error) {
	var dst T
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)

	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&dst); err != nil {
		return dst, err
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return dst, errRequestBodyMustContainSingleJSON
		}
		return dst, err
	}
	return dst, nil
}

func writeRequestBodyTooLarge(w http.ResponseWriter, err error) bool {
	if _, ok := errors.AsType[*http.MaxBytesError](err); !ok {
		return false
	}
	WriteAPIError(w, http.StatusRequestEntityTooLarge, types.APIErrorCodeInvalidRequest, "request body too large")
	return true
}

func httpJSONRequest(payload any, headers http.Header) (io.Reader, http.Header, error) {
	reqHeaders := make(http.Header, len(headers))
	for key, values := range headers {
		reqHeaders[key] = append([]string(nil), values...)
	}

	if payload == nil {
		return nil, reqHeaders, nil
	}

	buf, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal payload: %w", err)
	}
	if reqHeaders.Get("Content-Type") == "" {
		reqHeaders.Set("Content-Type", "application/json")
	}
	return bytes.NewReader(buf), reqHeaders, nil
}
