module github.com/gosuda/portal-tunnel/v2/cmd/portal-desktop

go 1.27.4

// The desktop client builds against the Agent of the same checkout, and its
// GUI dependencies stay out of the module the CLI, SDK and relay build from.
replace github.com/gosuda/portal-tunnel/v2 => ../..

require (
	github.com/gosuda/portal-tunnel/v2 v2.0.0-00010101000000-000000000000
	github.com/ironpark/ggui v0.35.3
	golang.org/x/sys v0.51.0
)

require (
	filippo.io/bigmod v0.1.1-0.20260103110540-f8a47775ebe5 // indirect
	filippo.io/edwards25519 v1.2.0 // indirect
	github.com/beevik/etree v1.8.1 // indirect
	github.com/btcsuite/btcutil v1.0.2 // indirect
	github.com/coder/websocket v1.8.17 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1 // indirect
	github.com/ebitengine/hideconsole v1.0.0 // indirect
	github.com/ebitengine/purego v0.11.3 // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	github.com/gogpu/naga v0.22.8 // indirect
	github.com/golang/protobuf v1.5.4 // indirect
	github.com/gosuda/keyless_tls v0.0.8-0.20270101142459-e0213baf8393 // indirect
	github.com/gosuda/x402-facilitator v0.0.6-0.20261222201804-0a27b6f73359 // indirect
	github.com/iotaledger/bcs-go v0.0.0-20250716100925-71f848cac593 // indirect
	github.com/iotaledger/hive.go/constraints v0.0.0-20240520064018-c635e5900894 // indirect
	github.com/ironpark/ggfx v0.15.1 // indirect
	github.com/ironpark/ggwd v0.10.0 // indirect
	github.com/ironpark/keychain v0.1.1 // indirect
	github.com/ironpark/svgx v0.4.0 // indirect
	github.com/jonboulle/clockwork v0.5.0 // indirect
	github.com/libp2p/go-buffer-pool v0.0.2 // indirect
	github.com/libp2p/go-yamux/v5 v5.1.0 // indirect
	github.com/mattermost/xml-roundtrip-validator v0.1.0 // indirect
	github.com/mattn/go-colorable v0.1.15 // indirect
	github.com/mattn/go-isatty v0.0.22 // indirect
	github.com/miekg/dns v1.1.74 // indirect
	github.com/pelletier/go-toml/v2 v2.4.3 // indirect
	github.com/quic-go/quic-go v0.64.1 // indirect
	github.com/rs/zerolog v1.35.1 // indirect
	github.com/russellhaering/gosaml2 v0.13.0 // indirect
	github.com/russellhaering/goxmldsig v1.6.2 // indirect
	github.com/samber/lo v1.49.1 // indirect
	github.com/stretchr/testify v1.12.1 // indirect
	github.com/tyler-smith/go-bip39 v1.1.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/image v0.49.0 // indirect
	golang.org/x/mod v0.44.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/oauth2 v0.38.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/time v0.16.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261208174415-ec42e8b014cb // indirect
	google.golang.org/grpc v1.86.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
	gosuda.org/ivnp v0.21.0 // indirect
)
