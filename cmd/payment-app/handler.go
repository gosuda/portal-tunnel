package main

import (
	"cmp"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"strings"
	"time"

	x402http "github.com/gosuda/x402-facilitator/resource/http"
	"github.com/gosuda/x402-facilitator/resource/paywall"
	suischeme "github.com/gosuda/x402-facilitator/scheme/sui"
	suifacilitator "github.com/gosuda/x402-facilitator/scheme/sui/facilitator"
	suihttp "github.com/gosuda/x402-facilitator/scheme/sui/http"
	facilitatortypes "github.com/gosuda/x402-facilitator/types"

	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

var errX402UsdcPaymentRequiresValidSui = errors.New("x402 USDC payment requires a valid Sui pay-to address")

//go:embed static/index.html static/photo.html static/style.css
var staticFiles embed.FS

const paidPhotoPath = "/paid/photo"

const usdcAssetSymbol = "USDC"

const defaultMaxTimeoutSeconds = 60

var (
	indexPage = template.Must(template.ParseFS(staticFiles, "static/index.html"))
	photoPage = template.Must(template.ParseFS(staticFiles, "static/photo.html"))
)

type paymentHandlerConfig struct {
	Metadata          types.LeaseMetadata
	Testnet           bool
	PayTo             string
	Amount            string
	MaxTimeoutSeconds int
	RequestTimeout    time.Duration
	Endpoints         []string
	PhotoURL          string
}

type paymentHandler struct {
	metadata    types.LeaseMetadata
	network     string
	networkName string
	asset       string
	amount      string
	payTo       string
	photoURL    string
}

type paymentPageData struct {
	PageTitle        string
	PageDescription  string
	URL              string
	OGImage          string
	ProtectedPath    string
	Network          string
	NetworkName      string
	Asset            string
	Amount           string
	PhotoURL         string
	RecipientAddress string
	TransactionID    string
	ConfigJSON       template.JS
}

func resolvePaymentRequirements(cfg paymentHandlerConfig) (facilitatortypes.PaymentRequirements, *paymentHandler, error) {
	network := "sui:mainnet"
	if cfg.Testnet {
		network = "sui:testnet"
	}
	asset, ok := suischeme.GetGaslessStablecoinType(network, usdcAssetSymbol)
	if !ok {
		return facilitatortypes.PaymentRequirements{}, nil, fmt.Errorf("x402 %s is not registered on %s", usdcAssetSymbol, network)
	}
	payTo := suischeme.NormalizeAddress(cfg.PayTo)
	if payTo == "" {
		return facilitatortypes.PaymentRequirements{}, nil, errX402UsdcPaymentRequiresValidSui
	}
	amount, err := suischeme.StablecoinAmountToAtomic(network, usdcAssetSymbol, cfg.Amount)
	if err != nil {
		return facilitatortypes.PaymentRequirements{}, nil, fmt.Errorf("x402 USDC amount: %w", err)
	}
	maxTimeoutSeconds := cfg.MaxTimeoutSeconds
	if maxTimeoutSeconds <= 0 {
		maxTimeoutSeconds = defaultMaxTimeoutSeconds
	}
	handler := &paymentHandler{
		metadata:    cfg.Metadata.Copy(),
		photoURL:    strings.TrimSpace(cfg.PhotoURL),
		network:     network,
		networkName: suischeme.GetNetworkName(network),
		asset:       asset,
		amount:      amount,
		payTo:       payTo,
	}
	requirements := facilitatortypes.PaymentRequirements{
		Scheme:            string(facilitatortypes.Exact),
		Network:           network,
		Asset:             asset,
		Amount:            amount,
		PayTo:             payTo,
		MaxTimeoutSeconds: maxTimeoutSeconds,
		Extra: map[string]any{
			"asset":               usdcAssetSymbol,
			"assetTransferMethod": "sui-gasless-stablecoin-address-balance",
		},
	}
	return requirements, handler, nil
}

type suiFacilitatorPool []*suifacilitator.SuiFacilitator

func newSuiFacilitatorPool(network string, endpoints []string, opts suifacilitator.SuiFacilitatorOptions) (suiFacilitatorPool, error) {
	endpoints = utils.CompactStrings(endpoints)
	if len(endpoints) == 0 {
		endpoints = []string{""}
	}
	pool := make(suiFacilitatorPool, 0, len(endpoints))
	for _, endpoint := range endpoints {
		fac, err := suifacilitator.NewSuiFacilitatorWithOptions(network, endpoint, "", opts)
		if err != nil {
			_ = pool.Close()
			return nil, err
		}
		pool = append(pool, fac)
	}
	return pool, nil
}

func (p suiFacilitatorPool) Verify(ctx context.Context, payload *facilitatortypes.PaymentPayload, req *facilitatortypes.PaymentRequirements) (*facilitatortypes.PaymentVerifyResponse, error) {
	var lastErr error
	for _, fac := range p {
		resp, err := fac.Verify(ctx, payload, req)
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (p suiFacilitatorPool) Settle(ctx context.Context, payload *facilitatortypes.PaymentPayload, req *facilitatortypes.PaymentRequirements) (*facilitatortypes.PaymentSettleResponse, error) {
	var lastErr error
	for _, fac := range p {
		resp, err := fac.Settle(ctx, payload, req)
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (p suiFacilitatorPool) Close() error {
	var errs []error
	for _, fac := range p {
		errs = append(errs, fac.Close())
	}
	return errors.Join(errs...)
}

func newPaidPhotoGate(requirements facilitatortypes.PaymentRequirements, cfg paymentHandlerConfig) (*x402http.Gate, http.Handler, func() error, error) {
	facilitators, err := newSuiFacilitatorPool(requirements.Network, cfg.Endpoints, suifacilitator.SuiFacilitatorOptions{
		GaslessStablecoinTypes: []string{requirements.Asset},
	})
	if err != nil {
		return nil, nil, nil, err
	}
	gate, err := x402http.New(x402http.Config{
		Requirements: requirements,
		Facilitator:  facilitators,
		Resource: &facilitatortypes.ResourceInfo{
			URL:         paidPhotoPath,
			Description: cfg.Metadata.Description,
			MimeType:    "text/html",
		},
		RequestTimeout: cfg.RequestTimeout,
	})
	if err != nil {
		_ = facilitators.Close()
		return nil, nil, nil, err
	}
	prepareHandler, err := suihttp.NewPrepareHandler(suihttp.Config{
		Requirements:        requirements,
		ResourcePath:        paidPhotoPath,
		ResourceDescription: cfg.Metadata.Description,
		ResourceMimeType:    "text/html",
		Endpoints:           utils.CompactStrings(cfg.Endpoints),
		RequestTimeout:      cfg.RequestTimeout,
	})
	if err != nil {
		_ = facilitators.Close()
		return nil, nil, nil, err
	}
	return gate, prepareHandler, facilitators.Close, nil
}

func newHandler(cfg paymentHandlerConfig) (http.Handler, func() error, error) {
	requirements, handler, err := resolvePaymentRequirements(cfg)
	if err != nil {
		return nil, nil, err
	}
	gate, prepareHandler, closeFn, err := newPaidPhotoGate(requirements, cfg)
	if err != nil {
		return nil, nil, err
	}
	staticFS, err := fs.Sub(staticFiles, "static")
	if err != nil {
		_ = closeFn()
		return nil, nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("/static/style.css", http.StripPrefix("/static/", http.FileServer(http.FS(staticFS))))
	mux.Handle(paywall.ClientPath, suihttp.ClientHandler())
	mux.Handle(paywall.PreparePath, prepareHandler)
	mux.HandleFunc("/", handler.handleIndex)
	mux.Handle(paidPhotoPath, gate.Wrap(http.HandlerFunc(handler.renderPaidPhoto)))
	return mux, closeFn, nil
}

func (h *paymentHandler) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if !utils.RequireMethod(w, r, http.MethodGet) {
		return
	}
	data := h.newPaymentPageData(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = indexPage.Execute(w, data)
}

func (h *paymentHandler) renderPaidPhoto(w http.ResponseWriter, r *http.Request) {
	data := h.newPaymentPageData(r)
	data.URL = utils.PublicURLForPath(r, paidPhotoPath)
	if settlement, ok := x402http.SettlementFrom(r.Context()); ok {
		data.TransactionID = settlement.Transaction
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = photoPage.Execute(w, data)
}

func (h *paymentHandler) newPaymentPageData(r *http.Request) paymentPageData {
	description := strings.TrimSpace(h.metadata.Description)
	description = cmp.Or(description, "Connect a Sui wallet, settle USDC with x402, and reveal the protected image.")
	amount := h.amount
	if formatted, err := suischeme.FormatStablecoinAtomicAmount(h.network, usdcAssetSymbol, h.amount); err == nil {
		amount = formatted
	}
	config := map[string]any{
		"network":       h.network,
		"networkName":   h.networkName,
		"asset":         h.asset,
		"amount":        h.amount,
		"payTo":         h.payTo,
		"preparePath":   paywall.PreparePath,
		"protectedPath": paidPhotoPath,
	}
	configJSON, err := json.Marshal(config)
	if err != nil {
		configJSON = []byte("{}")
	}
	return paymentPageData{
		PageTitle:        "Portal Sui Wallet Payment",
		PageDescription:  description,
		URL:              utils.PublicURLForPath(r, "/"),
		OGImage:          h.metadata.Thumbnail,
		ProtectedPath:    paidPhotoPath,
		Network:          h.network,
		NetworkName:      h.networkName,
		Asset:            h.asset,
		Amount:           amount,
		PhotoURL:         h.photoURL,
		RecipientAddress: h.payTo,
		ConfigJSON:       template.JS(string(configJSON)),
	}
}
