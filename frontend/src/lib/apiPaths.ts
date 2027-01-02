export const RELAY_API_PATHS = {
  public: {
    state: "/api/state",
    services: "/api/services",
    federatedComments: "/api/services/comments",
    comments: "/api/comments",
    commentsVote: "/api/comments/vote",
    commentsDelete: "/api/comments/delete",
    reputationVote: "/api/reputation/vote",
  },
  admin: {
    root: "/api/admin",
    authLogin: "/api/admin/auth/login",
    logout: "/api/admin/auth/logout",
    authStatus: "/api/admin/auth/status",
  },
  policy: {
    root: "/api/policy",
    state: "/api/policy/state",
    leases: "/api/policy/leases",
  },
  sdk: {
    domain: "/sdk/domain",
  },
  discovery: "/discovery",
  install: {
    shell: "/api/install.sh",
    powershell: "/api/install.ps1",
  },
} as const;

export const ROUTE_PATHS = {
  home: "/",
  serverDetail: "/server/:id",
  admin: "/admin",
} as const;

export function buildServerDetailPath(serverId: string): string {
  return `/server/${encodeURIComponent(serverId)}`;
}
