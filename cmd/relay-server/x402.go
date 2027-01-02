package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	facilitatorapi "github.com/gosuda/x402-facilitator/api"
	suischeme "github.com/gosuda/x402-facilitator/scheme/sui"
	suifacilitator "github.com/gosuda/x402-facilitator/scheme/sui/facilitator"
	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/cmd/relay-server/policy"
	"github.com/gosuda/portal-tunnel/v2/portal"
	"github.com/gosuda/portal-tunnel/v2/portal/tenantpay"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

var (
	errX402FacilitatorRequiresValidSuiPay = errors.New("x402 facilitator requires a valid Sui pay-to address")
)

type x402FacilitatorSettings struct {
	Enabled bool
	Testnet bool
	PayTo   string
	Tenants []tenantpay.Tenant
}

func resolveX402Facilitator(cfg appConfig) (x402FacilitatorSettings, error) {
	var settings x402FacilitatorSettings
	if cfg.X402Enabled {
		settings.PayTo = suischeme.NormalizeAddress(cfg.X402PayTo)
		if settings.PayTo == "" {
			return settings, errX402FacilitatorRequiresValidSuiPay
		}
		settings.Enabled, settings.Testnet = true, cfg.X402Testnet
	}
	if cfg.X402Tenants != "" {
		file, err := os.Open(cfg.X402Tenants)
		if err != nil {
			return settings, fmt.Errorf("open x402 tenants: %w", err)
		}
		defer file.Close()
		dec := json.NewDecoder(file)
		dec.DisallowUnknownFields()
		if dec.Decode(&settings.Tenants) != nil || len(settings.Tenants) == 0 || dec.Decode(new(struct{})) != io.EOF {
			return settings, errors.New("x402 tenants must be a non-empty JSON array of tenant configurations")
		}
	}
	return settings, nil
}

const (
	pathX402Facilitator = "/api/x402"
	x402SupportedPath   = pathX402Facilitator + "/supported"
)

type x402FacilitatorInfo struct {
	Enabled      bool   `json:"enabled"`
	URL          string `json:"url,omitempty"`
	Network      string `json:"network,omitempty"`
	NetworkName  string `json:"network_name,omitempty"`
	SupportedURL string `json:"supported_url,omitempty"`
	PayTo        string `json:"pay_to,omitempty"`
}

type domainResponse struct {
	types.DomainResponse
	X402       x402FacilitatorInfo  `json:"x402"`
	X402Tenant *x402FacilitatorInfo `json:"x402_tenant,omitempty"`
}

func mountRelayRoutes(settings x402FacilitatorSettings, server *portal.Server, policies *policy.Store, mux *http.ServeMux) (func() error, error) {
	network := "sui:mainnet"
	if settings.Testnet {
		network = "sui:testnet"
	}

	closeFn := func() error { return nil }
	if settings.Enabled {
		asset, ok := suischeme.GetGaslessStablecoinType(network, "USDC")
		if !ok {
			return nil, fmt.Errorf("x402 USDC is not registered on %s", network)
		}
		facilitator, err := suifacilitator.NewSuiFacilitatorWithOptions(network, "", "", suifacilitator.SuiFacilitatorOptions{
			GaslessStablecoinTypes: []string{asset},
		})
		if err != nil {
			return nil, fmt.Errorf("mount x402 facilitator: %w", err)
		}
		closeFn = facilitator.Close
		mux.Handle(pathX402Facilitator+"/", http.StripPrefix(pathX402Facilitator, facilitatorapi.NewServer(facilitator)))
		log.Info().Str("path", pathX402Facilitator).Str("network", network).Msg("relay-owned x402 facilitator enabled")
	}

	if len(settings.Tenants) != 0 {
		tenants, err := tenantpay.New(settings.Tenants)
		if err != nil {
			_ = closeFn()
			return nil, fmt.Errorf("mount x402 tenants: %w", err)
		}
		closeOwned := closeFn
		closeFn = func() error { return errors.Join(tenants.Close(), closeOwned()) }
		mux.Handle(types.PathTenantPayment, tenants)
		log.Info().Str("path", types.PathTenantPayment).Msg("tunnel x402 payments enabled")
	}

	mux.HandleFunc(types.PathSDKDomain, func(w http.ResponseWriter, r *http.Request) {
		if !utils.RequireMethod(w, r, http.MethodGet) {
			return
		}
		report := domainResponse{DomainResponse: server.DomainReport()}
		report.ApprovalMode = string(policies.Mode())
		if settings.Enabled {
			baseURL := strings.TrimRight(server.PortalURL(), "/")
			report.X402 = x402FacilitatorInfo{
				Enabled:      true,
				URL:          baseURL + pathX402Facilitator,
				Network:      network,
				NetworkName:  suischeme.GetNetworkName(network),
				SupportedURL: baseURL + x402SupportedPath,
				PayTo:        settings.PayTo,
			}
		}
		if len(settings.Tenants) != 0 {
			report.X402Tenant = &x402FacilitatorInfo{
				Enabled: true,
				URL:     strings.TrimRight(server.PortalURL(), "/") + strings.TrimSuffix(types.PathTenantPayment, "/"),
			}
		}
		utils.WriteAPIData(w, http.StatusOK, report)
	})
	return closeFn, nil
}
