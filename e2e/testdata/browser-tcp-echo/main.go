//go:build js && wasm

// Command browser-tcp-echo serves a raw TCP echo from a browser page.
package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall/js"

	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/sdk"
)

func main() {
	location := js.Global().Get("location")
	origin := location.Get("origin").String()
	relayURL := js.Global().Get("URLSearchParams").New(location.Get("search")).Call("get", "relay").String()
	// serve returns only when it fails.
	report(origin+"/error", serve(origin, relayURL).Error())
}

func serve(origin, relayURL string) error {
	ctx := context.Background()
	id, err := identity.Generate("browser-tcp")
	if err != nil {
		return err
	}
	exposure, err := sdk.Expose(ctx, id, []string{relayURL}, sdk.WithTCP())
	if err != nil {
		return err
	}
	ready, err := exposure.WaitTCPReady(ctx)
	if err != nil {
		return err
	}
	report(origin+"/ready", ready[0].TCPAddr)
	for {
		conn, err := exposure.Accept()
		if err != nil {
			return err
		}
		go echo(conn)
	}
}

func echo(conn net.Conn) {
	defer conn.Close()
	_, _ = io.Copy(conn, conn)
}

func report(url, body string) {
	response, err := http.Post(url, "text/plain", strings.NewReader(body))
	if err == nil {
		_ = response.Body.Close()
	}
}
