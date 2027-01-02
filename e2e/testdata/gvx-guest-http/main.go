package main

import (
	"context"
	"encoding/json"
	"flag"
	"net"
	"net/http"
	"os"
	"time"
)

type statusResponse struct {
	Marker          string `json:"marker"`
	Tag             string `json:"tag"`
	HasIdentityJSON bool   `json:"has_identity_json"`
	HasAuthSecret   bool   `json:"has_auth_secret"`
	HasHostMarker   bool   `json:"has_host_marker"`
}

func main() {
	listenAddr := flag.String("listen", ":8080", "guest listen address")
	mode := flag.String("mode", "serve", "guest behavior: serve or fail-startup")
	tag := flag.String("tag", "default", "marker tag echoed in responses")
	hostMarkerPath := flag.String("host-marker", "", "host path that must not exist in the guest")
	flag.Parse()

	if *mode == "fail-startup" {
		_, _ = os.Stderr.WriteString("guest simulated startup failure\n")
		os.Exit(1)
	}

	mux := http.NewServeMux()
	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hasHostMarker := false
		if *hostMarkerPath != "" {
			if _, err := os.Stat(*hostMarkerPath); err == nil {
				hasHostMarker = true
			}
		}
		resp := statusResponse{
			Marker:          "portal-gvx-e2e-ok",
			Tag:             *tag,
			HasIdentityJSON: os.Getenv("IDENTITY_JSON") != "",
			HasAuthSecret:   os.Getenv("AUTH_OIDC_CLIENT_SECRET") != "" || os.Getenv("AUTH_IDENTITY_PROOF") != "" || os.Getenv("CSPR_CLOUD_API_KEY") != "" || r.Header.Get("X-Portal-Access-Credential") != "",
			HasHostMarker:   hasHostMarker,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("/probe-tcp", func(w http.ResponseWriter, r *http.Request) {
		addr := r.URL.Query().Get("addr")
		ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
		defer cancel()
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = conn.Close()
			http.Error(w, "unexpectedly connected to "+addr, http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("blocked"))
	})

	mux.HandleFunc("/probe-dns", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
		defer cancel()
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, "10.0.2.3:53")
			},
		}
		if addrs, err := resolver.LookupHost(ctx, "example.com"); err == nil && len(addrs) > 0 {
			http.Error(w, "unexpectedly resolved DNS", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("blocked"))
	})

	mux.HandleFunc("/quit", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("bye"))
		go func() {
			time.Sleep(50 * time.Millisecond)
			_ = srv.Shutdown(context.Background())
		}()
	})

	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		_, _ = os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(1)
	}
}
