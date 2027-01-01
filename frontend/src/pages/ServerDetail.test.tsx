// @vitest-environment-options {"url":"https://remote-svc.example.com/"}
import { act, fireEvent, render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { BaseServer } from "@/lib/server";
import type { ReputationSummary } from "@/types/api";
import { ServerDetail } from "./ServerDetail";

vi.mock("@ssgoi/react", () => ({
  SsgoiTransition: ({ children }: { children?: ReactNode }) => <>{children}</>,
}));

const FLAGGED: ReputationSummary = {
  hostname: "svc.example.com",
  up: 1,
  down: 9,
  total: 10,
  viewer_vote: "",
};

const SERVER_STATE: BaseServer = {
  id: "svc.example.com",
  name: "svc",
  description: "a service",
  tags: [],
  thumbnail: "",
  owner: "",
  online: true,
  dns: "svc.example.com",
  link: "https://svc.example.com/",
};

function renderDetail(reputation?: ReputationSummary, overrides: Partial<BaseServer> = {}) {
  return render(
    <MemoryRouter
      initialEntries={[
        "/",
        {
          pathname: "/server/svc.example.com",
          state: { ...SERVER_STATE, ...overrides, reputation },
        },
      ]}
      initialIndex={1}
    >
      <Routes>
        <Route path="/" element={<div>directory</div>} />
        <Route path="/server/:id" element={<ServerDetail />} />
      </Routes>
    </MemoryRouter>
  );
}

describe("ServerDetail reputation gate", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    sessionStorage.clear();
    localStorage.clear();
  });

  afterEach(() => {
    window.history.replaceState(null, "", "/");
    vi.useRealTimers();
  });

  it("renders the warning gate for flagged services instead of auto-opening", () => {
    renderDetail(FLAGGED);

    act(() => {
      vi.advanceTimersByTime(1500);
    });

    expect(sessionStorage.getItem("isPush")).toBeNull();
    expect(screen.getByText(/negative community ratings/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: /open anyway/i })).toBeTruthy();
  });

  it("records its navigation bookkeeping on Open anyway", () => {
    renderDetail(FLAGGED);

    fireEvent.click(screen.getByRole("button", { name: /open anyway/i }));

    expect(sessionStorage.getItem("isPush")).toBe("true");
    expect(localStorage.getItem("isPush")).toBeNull();
  });

  it("falls back to a live HTTPS discovered location when link is empty", () => {
    renderDetail(FLAGGED, {
      link: "",
      remoteOnly: true,
      locations: [
        {
          relay_url: "https://relay.example.com",
          // jsdom supports real same-document navigation via a fragment.
          url: "https://remote-svc.example.com/#service",
          current_relay: false,
          reported_ready: true,
          observed_at: new Date().toISOString(),
          expires_at: new Date(Date.now() + 60_000).toISOString(),
          verification: "relay-reported",
        },
      ],
    });

    fireEvent.click(screen.getByRole("button", { name: /open anyway/i }));
    expect(window.location.href).toBe("https://remote-svc.example.com/#service");
  });

  it("redirects to the directory when no navigable HTTPS link exists", () => {
    renderDetail(FLAGGED, {
      link: "",
      remoteOnly: true,
      locations: [
        {
          relay_url: "https://relay.example.com",
          url: "https://tcp-only.example.com/",
          tcp_addr: "relay.example.com:40001",
          current_relay: false,
          reported_ready: true,
          observed_at: new Date().toISOString(),
          expires_at: new Date(Date.now() + 60_000).toISOString(),
          verification: "relay-reported",
        },
      ],
    });

    expect(screen.getByText("directory")).toBeTruthy();
    expect(sessionStorage.getItem("isPush")).toBeNull();
  });

  it("returns to the directory when this tab already left for the service", () => {
    sessionStorage.setItem("isPush", "true");
    renderDetail();

    expect(screen.getByText("directory")).toBeTruthy();
    expect(sessionStorage.getItem("isPush")).toBeNull();
  });

  it("ignores a flag left in local storage by another tab", () => {
    localStorage.setItem("isPush", "true");
    renderDetail(FLAGGED);

    expect(screen.getByRole("button", { name: /open anyway/i })).toBeTruthy();
  });
});
