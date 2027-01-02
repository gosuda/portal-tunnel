package types

// PathTenantPayment is the relay's authenticated tunnel payment API prefix.
const PathTenantPayment = "/api/x402/tenant/"

// TenantPaymentRequest identifies one preconfigured tenant policy. The bearer
// credential selects the tenant. No application request or RPC URL is sent.
type TenantPaymentRequest struct {
	Network   string `json:"network"`
	Asset     string `json:"asset,omitempty"`
	PayTo     string `json:"pay_to"`
	Prefix    string `json:"prefix"`
	Amount    string `json:"amount"`
	Sender    string `json:"sender,omitempty"`
	Signature string `json:"signature,omitempty"`
}
