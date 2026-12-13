import type { JSX } from "react";
import { useEffect, useState } from "react";
import { KeyRound, Loader2, LogOut } from "lucide-react";
import { Button } from "@/components/ui/button";
import { PortalLogo } from "@/components/PortalLogo";
import { ThemeToggleButton } from "@/components/ThemeToggleButton";
import type { AdminAuth } from "@/hooks/useAuth";
import { apiClient } from "@/lib/apiClient";
import { RELAY_API_PATHS, ROUTE_PATHS } from "@/lib/apiPaths";
import type { DomainResponse } from "@/types/api";

interface AdminHeaderProps {
  auth: AdminAuth;
}

async function fetchHeaderMetadata(
  isCancelled: () => boolean,
  setReleaseVersion: (version: string) => void,
  setENSVerified: (verified: boolean) => void
): Promise<void> {
  try {
    const status = await apiClient.get<DomainResponse>(
      RELAY_API_PATHS.sdk.domain
    );
    if (isCancelled()) {
      return;
    }
    const fetchedVersion =
      typeof status?.release_version === "string"
        ? status.release_version.trim()
        : "";
    setReleaseVersion(fetchedVersion);
    setENSVerified(status?.ens?.verified === true);
  } catch {
    if (isCancelled()) {
      return;
    }
    setReleaseVersion("");
    setENSVerified(false);
  }
}

export function AdminHeader({
  auth,
}: AdminHeaderProps): JSX.Element {
  const [releaseVersion, setReleaseVersion] = useState("");
  const [ensVerified, setENSVerified] = useState(false);
  const { isAuthenticated, login, logout } = auth;
  const [adminToken, setAdminToken] = useState("");
  const [authError, setAuthError] = useState("");
  const [isLoggingIn, setIsLoggingIn] = useState(false);

  const handleAdminLogin = async () => {
    if (isLoggingIn) return;
    setAuthError("");
    setIsLoggingIn(true);
    const result = await login(adminToken).finally(() => setIsLoggingIn(false));
    if (!result.success) {
      setAuthError(result.error || "Admin login failed.");
      return;
    }
    setAdminToken("");
  };

  const handleLogout = async () => {
    setAuthError("");
    await logout();
  };

  useEffect(() => {
    let cancelled = false;
    void fetchHeaderMetadata(() => cancelled, setReleaseVersion, setENSVerified);
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <header className="flex items-center justify-between gap-4 pb-2">
      <div className="flex min-w-0 items-center text-foreground">
        <a
          href={ROUTE_PATHS.home}
          className="flex shrink-0 items-center justify-center"
          aria-label="Portal home"
        >
          <PortalLogo
            width="19"
            height="29"
            className="h-[29px] w-[19px] text-primary drop-shadow-[0_0_8px_rgb(var(--stage-accent)/0.45)]"
          />
        </a>

        <div className="ml-[19px] flex min-w-0 items-center gap-[12px]">
          <h2 className="min-w-0 text-[21px] leading-none font-extrabold tracking-[0.02em] text-foreground">
            PORTAL ADMIN
          </h2>
          {releaseVersion && (
            <span className="inline-flex h-[24px] items-center rounded-[6px] border border-border bg-secondary/85 px-[10px] font-mono text-[11px] font-semibold text-foreground/80">
              {releaseVersion}
            </span>
          )}
          {ensVerified && (
            <span className="hidden lg:inline-flex h-[24px] items-center rounded-[6px] bg-primary/12 px-2.5 text-xs font-semibold text-primary ring-1 ring-primary/20">
              ENS verified
            </span>
          )}
        </div>
      </div>

      <div className="flex shrink-0 items-center gap-3">
        <ThemeToggleButton className="inline-flex shrink-0" />

        <div className="flex max-w-full flex-wrap items-center justify-end gap-2">
          {authError && (
            <span className="max-w-64 text-right text-xs font-medium text-destructive">
              {authError}
            </span>
          )}

          {!isAuthenticated ? (
            <form
              className="flex max-w-full flex-wrap items-center justify-end gap-2"
              onSubmit={(event) => {
                event.preventDefault();
                void handleAdminLogin();
              }}
            >
              <input
                type="password"
                value={adminToken}
                onChange={(event) => setAdminToken(event.target.value)}
                placeholder="Admin token"
                autoComplete="current-password"
                className="h-10 w-44 rounded-md border border-border/70 bg-background/90 px-4 text-sm text-foreground shadow-sm outline-none transition focus:border-primary/50 sm:w-56"
                disabled={isLoggingIn}
              />
              <Button
                type="submit"
                variant="outline"
                disabled={isLoggingIn}
                className="h-10 rounded-md border-border/70 bg-background/90 px-4 text-foreground shadow-sm transition-colors hover:border-primary/40 hover:text-primary disabled:cursor-not-allowed"
              >
                {isLoggingIn ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <KeyRound className="h-4 w-4" />
                )}
                <span className="text-sm font-semibold">Login</span>
              </Button>
            </form>
          ) : (
            <Button
              variant="outline"
              size="icon"
              onClick={handleLogout}
              className="h-10 w-10 cursor-pointer rounded-md border-border/70 bg-background/90 text-foreground shadow-sm transition-colors hover:border-destructive/40 hover:bg-background hover:text-destructive"
              aria-label="Logout"
              title="Logout"
            >
              <LogOut className="h-4 w-4" />
            </Button>
          )}
        </div>
      </div>
    </header>
  );
}
