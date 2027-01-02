package types

const (
	PathRoot            = "/"
	PathLLMs            = "/llms.txt"
	PathAPIPrefix       = "/api"
	PathHealthz         = PathAPIPrefix + "/healthz"
	PathState           = PathAPIPrefix + "/state"
	PathServices        = PathAPIPrefix + "/services"
	PathServiceComments = PathServices + "/comments"
	PathReputationVote  = PathAPIPrefix + "/reputation/vote"
	PathComments        = PathAPIPrefix + "/comments"
	PathCommentsVote    = PathComments + "/vote"
	PathCommentsDelete  = PathComments + "/delete"

	PathAdmin           = PathAPIPrefix + "/admin"
	PathAdminPrefix     = PathAdmin + "/"
	PathAdminAuthLogin  = PathAdmin + "/auth/login"
	PathAdminLogout     = PathAdmin + "/auth/logout"
	PathAdminAuthStatus = PathAdmin + "/auth/status"

	PathPolicy       = PathAPIPrefix + "/policy"
	PathPolicyPrefix = PathPolicy + "/"
	PathPolicyState  = PathPolicy + "/state"
	PathPolicyLeases = PathPolicy + "/leases"

	PathInstallShell      = PathAPIPrefix + "/install.sh"
	PathInstallPowerShell = PathAPIPrefix + "/install.ps1"
	PathInstallBinPrefix  = PathAPIPrefix + "/install/bin/"

	PathV1TenantCertificate = PathV1Prefix + "/tenant-certificate"
	PathV1Prefix            = "/v1"
	PathV1Sign              = PathV1Prefix + "/sign"

	PathSDKPrefix            = "/sdk"
	PathSDKDomain            = PathSDKPrefix + "/domain"
	PathSDKRegisterChallenge = PathSDKPrefix + "/register/challenge"
	PathSDKRegister          = PathSDKPrefix + "/register"
	PathSDKRenew             = PathSDKPrefix + "/renew"
	PathSDKReverse           = PathSDKPrefix + "/reverse"
	PathSDKUnregister        = PathSDKPrefix + "/unregister"
	PathSDKConnect           = PathSDKPrefix + "/connect"
	PathSDKCertificateChain  = PathSDKPrefix + "/certificate-chain"
	PathSDKCache             = PathSDKPrefix + "/cache"

	PathDiscovery         = "/discovery"
	PathDiscoveryAnnounce = PathDiscovery + "/announce"
)

// ReservedRootPrefixes are relay-owned root-host path trees never served by the SPA fallback.
var ReservedRootPrefixes = []string{PathAPIPrefix, PathSDKPrefix, PathDiscovery, PathV1Prefix}

const (
	// PathApplicationAuthPrefix is reserved by the application sign-in gate.
	// Applications must not serve their own routes under it.
	PathApplicationAuthPrefix       = "/_portal/auth/"
	PathApplicationAuthLogin        = PathApplicationAuthPrefix + "login"
	PathApplicationAuthChallenge    = PathApplicationAuthPrefix + "challenge"
	PathApplicationAuthVerify       = PathApplicationAuthPrefix + "verify"
	PathApplicationAuthRedeem       = PathApplicationAuthPrefix + "redeem"
	PathApplicationAuthCallback     = PathApplicationAuthPrefix + "callback"
	PathApplicationAuthLogout       = PathApplicationAuthPrefix + "logout"
	PathApplicationAuthEmailRequest = PathApplicationAuthPrefix + "email/request"
	PathApplicationAuthEmailRedeem  = PathApplicationAuthPrefix + "email/redeem"
	PathApplicationAuthSAMLACS      = PathApplicationAuthPrefix + "saml/acs"
	PathApplicationAuthSAMLMetadata = PathApplicationAuthPrefix + "saml/metadata"

	// PathWebUpgradePrefix is reserved by the opt-in browser download upgrade
	// runtime. Activation is skipped when an application route conflicts with it.
	PathWebUpgradePrefix            = "/_portal/upgrade/"
	PathWebUpgradeBootstrap         = PathWebUpgradePrefix + "bootstrap.js"
	PathWebUpgradeRuntime           = PathWebUpgradePrefix + "runtime.js"
	PathWebUpgradePolicy            = PathWebUpgradePrefix + "policy.js"
	PathWebUpgradeCrypto            = PathWebUpgradePrefix + "crypto.js"
	PathWebUpgradeWorker            = PathWebUpgradePrefix + "sw.js"
	PathWebUpgradeProviderIVNP      = PathWebUpgradePrefix + "providers/ivnp.js"
	PathWebUpgradeDiscovery         = PathWebUpgradePrefix + "discovery"
	PathWebUpgradeSignal            = PathWebUpgradePrefix + "signal"
	PathWebUpgradeDisable           = PathWebUpgradePrefix + "disable"
	PathWebUpgradePublisherManifest = "/.well-known/portal-upgrade.json"
)

const (
	PathAgentPrefix        = "/agent"
	PathAgentStatus        = PathAgentPrefix + "/status"
	PathAgentShutdown      = PathAgentPrefix + "/shutdown"
	PathAgentTunnels       = PathAgentPrefix + "/tunnels"
	PathAgentTunnelsPrefix = PathAgentPrefix + "/tunnels/"
	PathAgentAuthChallenge = PathAgentPrefix + "/auth/challenge"
	PathAgentAuthLogin     = PathAgentPrefix + "/auth/login"
	PathAgentAuthLogout    = PathAgentPrefix + "/auth/logout"
	PathAgentAuthStatus    = PathAgentPrefix + "/auth/status"
)
