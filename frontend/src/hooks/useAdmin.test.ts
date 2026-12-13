import { act, renderHook, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { PolicyLease, PolicySettings } from "@/types/api";
import { useAdmin } from "@/hooks/useAdmin";
import { RELAY_API_PATHS } from "@/lib/apiPaths";
import { APIClientError, apiClient } from "@/lib/apiClient";

type DeferredPolicyState = {
  leases: PolicyLease[];
  policy: PolicySettings;
  pending?: { identity_key: string; expires_at: string }[];
};

vi.mock("@/hooks/useList", () => ({
  useList: vi.fn(() => ({
    searchQuery: "",
    status: "all",
    sortBy: "default",
    selectedTags: [],
    availableTags: [],
    filteredServers: [],
    handleSearchChange: vi.fn(),
    handleStatusChange: vi.fn(),
    handleSortByChange: vi.fn(),
    handleTagToggle: vi.fn(),
  })),
}));

vi.mock("@/lib/apiClient", async () => {
  const actual = await vi.importActual<typeof import("@/lib/apiClient")>(
    "@/lib/apiClient",
  );

  return {
    ...actual,
    apiClient: {
      get: vi.fn(),
      post: vi.fn(),
    },
  };
});

function buildSettings(approvalMode: "auto" | "manual" = "auto"): PolicySettings {
  return {
    approval_mode: approvalMode,
    udp: { enabled: false, max_leases: 0 },
    tcp_port: { enabled: false, max_leases: 0 },
  };
}

function buildLease(address: string, name: string = "relay-1"): PolicyLease {
  return {
    expires_at: "2026-03-04T00:00:00Z",
    first_seen_at: "2026-03-02T00:00:00Z",
    last_seen_at: "2026-03-03T00:00:00Z",
    identity_key: `${name.toLowerCase()}:${address.toLowerCase()}`,
    address,
    name,
    bps: 1024,
    client_ip: "203.0.113.10",
    reported_ip: "",
    hostname: "relay.example.com",
    canonical_hostname: `${name.toLowerCase()}-${address.slice(2).toLowerCase()}.example.com`,
    metadata: {
      description: "relay",
      tags: ["core"],
      thumbnail: "",
      owner: "ops",
    },
    ready: 1,
    is_approved: true,
    is_banned: address === "0x00000000000000000000000000000000000000A1",
    is_denied: false,
  };
}

async function waitForLoaded(result: { current: { loading: boolean } }) {
  await waitFor(() => {
    expect(result.current.loading).toBe(false);
  });
}

describe("useAdmin", () => {
  const mockGet = vi.mocked(apiClient.get);
  const mockPost = vi.mocked(apiClient.post);

  beforeEach(() => {
    vi.clearAllMocks();

    mockGet.mockImplementation(async (path: string) => {
      if (path === RELAY_API_PATHS.policy.state) {
        return {
          leases: [buildLease("0x00000000000000000000000000000000000000A1")],
          policy: { ...buildSettings(), approval_mode: "not-a-mode" },
        } as never;
      }
      throw new Error(`Unexpected GET path: ${path}`);
    });

    mockPost.mockImplementation(async <T>(path: string, body?: unknown): Promise<T> => {
      if (path === RELAY_API_PATHS.policy.root) {
        return body as T;
      }
      return {} as T;
    });
  });

  it("observes new pending requests while signed in and stops refreshing after sign-out", async () => {
    vi.useFakeTimers();
    const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(false);
    try {
      const state = { leases: [], policy: buildSettings("manual"), pending: [] };
      mockGet.mockResolvedValue(state);
      const { result, rerender, unmount } = renderHook(({ enabled }) => useAdmin(enabled), {
        initialProps: { enabled: true },
      });
      await act(async () => {});
      expect(result.current.pending).toEqual([]);

      const pending = [{ identity_key: "demo:0x1111111111111111111111111111111111111111", expires_at: "2026-12-01T00:00:00Z" }];
      mockGet.mockResolvedValue({ ...state, pending });
      await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
      expect(result.current.pending).toEqual(pending);

      rerender({ enabled: false });
      mockGet.mockResolvedValue(state);
      await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
      expect(result.current.pending).toEqual(pending);
      unmount();
    } finally {
      hidden.mockRestore();
      vi.useRealTimers();
    }
  });

  it("does not let an earlier refresh erase pending requests or an action failure", async () => {
    const pending = [{ identity_key: "demo:0x1111111111111111111111111111111111111111", expires_at: "2026-12-01T00:00:00Z" }];
    const state = { leases: [], policy: buildSettings("manual"), pending };
    mockGet.mockResolvedValue(state);
    const { result } = renderHook(() => useAdmin());
    await waitForLoaded(result);

    let resolveStale: ((value: DeferredPolicyState) => void) | undefined;
    mockGet.mockImplementationOnce(() => new Promise<DeferredPolicyState>((resolve) => { resolveStale = resolve; }) as never);
    let refresh: Promise<void> | undefined;
    act(() => { refresh = result.current.refresh(); });
    mockPost.mockRejectedValueOnce(new Error("Approval failed"));
    await act(async () => {
      await expect(result.current.handleApproveStatus(pending[0].identity_key, true)).rejects.toThrow("Approval failed");
    });
    await act(async () => {
      resolveStale?.({ ...state, pending: [] });
      await refresh;
    });

    expect(result.current.pending).toEqual(pending);
    expect(result.current.error).toBe("Approval failed");
  });

  it("normalizes fetchData results on success", async () => {
    const { result } = renderHook(() => useAdmin());

    await waitForLoaded(result);

    expect(result.current.error).toBe("");
    expect(result.current.approvalMode).toBe("auto");
    expect(result.current.servers[0]?.address).toBe("0x00000000000000000000000000000000000000A1");
    expect(result.current.servers[0]?.isBanned).toBe(true);
    expect(result.current.servers[0]?.bps).toBe(1024);
  });

  it("surfaces fetchData API errors", async () => {
    mockGet.mockImplementation(async (path: string) => {
      if (path === RELAY_API_PATHS.policy.state) {
        throw new APIClientError("failed to load leases", 500, "server_error");
      }
      throw new Error(`Unexpected GET path: ${path}`);
    });

    const { result } = renderHook(() => useAdmin());

    await waitForLoaded(result);

    expect(result.current.error).toBe("failed to load leases");
  });

  it("maps contract error codes to resilient admin messages", async () => {
    const { result } = renderHook(() => useAdmin());
    await waitForLoaded(result);

    vi.spyOn(window, "confirm").mockReturnValueOnce(true);
    mockPost.mockRejectedValueOnce(
      new APIClientError("request failed", 400, "invalid_mode"),
    );

    await act(async () => {
      await expect(result.current.handleApprovalModeChange("manual")).rejects.toBeInstanceOf(
        APIClientError,
      );
    });

    await waitFor(() => {
      expect(result.current.error).toBe(
        "Invalid approval mode. Choose auto or manual and retry.",
      );
    });
  });

  it("posts identity keys in lease policy bodies", async () => {
    const { result } = renderHook(() => useAdmin());
    await waitForLoaded(result);
    const identityKey = "relay-1:0x00000000000000000000000000000000000000a1";

    await act(async () => {
      await result.current.handleApproveStatus(identityKey, true);
    });

    const calledPaths = mockPost.mock.calls.map(([path]) => path as string);
    expect(calledPaths).toContain(RELAY_API_PATHS.policy.leases);
    expect(mockPost).toHaveBeenCalledWith(RELAY_API_PATHS.policy.leases, {
      identity_key: identityKey,
      is_approved: true,
    });
  });

  it("posts bps updates to the lease policy endpoint", async () => {
    const { result } = renderHook(() => useAdmin());
    await waitForLoaded(result);

    await act(async () => {
      await result.current.handleBPSChange(
        "relay-1:0x00000000000000000000000000000000000000a1",
        4096
      );
    });

    expect(mockPost).toHaveBeenCalledWith(
      RELAY_API_PATHS.policy.leases,
      {
        identity_key: "relay-1:0x00000000000000000000000000000000000000a1",
        bps: 4096,
      },
    );
  });

  it("resets a bandwidth override and refreshes the inherited limit", async () => {
    const { result } = renderHook(() => useAdmin());
    await waitForLoaded(result);

    const identityKey = "relay-1:0x00000000000000000000000000000000000000a1";
    mockGet.mockResolvedValueOnce({
      policy: buildSettings(),
      leases: [{ ...buildLease("0x00000000000000000000000000000000000000A1"), bps: 1048576 }],
    } as never);
    await act(async () => {
      await result.current.handleBPSChange(identityKey, null);
    });

    expect(mockPost).toHaveBeenCalledWith(RELAY_API_PATHS.policy.leases, {
      identity_key: identityKey,
      reset_bps: true,
    });
    expect(result.current.servers[0]?.bps).toBe(1048576);
  });

  it("keeps loading false while refreshing bps in the background", async () => {
    let getCalls = 0;
    let resolveRefresh:
      | ((value: DeferredPolicyState | PromiseLike<DeferredPolicyState>) => void)
      | undefined;

    mockGet.mockImplementation((path: string) => {
      if (path === RELAY_API_PATHS.policy.state) {
        getCalls++;
        if (getCalls === 1) {
          return Promise.resolve({
            leases: [buildLease("0x00000000000000000000000000000000000000A1")],
            policy: buildSettings(),
          } as never);
        }
        return new Promise<DeferredPolicyState>((resolve) => {
          resolveRefresh = resolve;
        }) as never;
      }
      throw new Error(`Unexpected GET path: ${path}`);
    });

    const { result } = renderHook(() => useAdmin());
    await waitForLoaded(result);

    let pending: Promise<void> | undefined;
    act(() => {
      pending = result.current.handleBPSChange(
        "relay-1:0x00000000000000000000000000000000000000a1",
        2048
      );
    });

    await waitFor(() => {
      expect(getCalls).toBe(2);
    });
    expect(result.current.loading).toBe(false);

    await act(async () => {
      resolveRefresh?.({
        leases: [{ ...buildLease("0x00000000000000000000000000000000000000A1"), bps: 2048 }],
        policy: buildSettings(),
      });
      await pending;
    });

    expect(result.current.servers[0]?.bps).toBe(2048);
  });

  it("bulk deny posts deduped identity keys in lease policy bodies", async () => {
    mockGet.mockImplementation(async (path: string) => {
      if (path === RELAY_API_PATHS.policy.state) {
        return {
          leases: [
            buildLease("0x00000000000000000000000000000000000000A1", "relay-1"),
            buildLease("0x00000000000000000000000000000000000000B2", "relay-2"),
          ],
          policy: buildSettings(),
        } as never;
      }
      throw new Error(`Unexpected GET path: ${path}`);
    });

    const { result } = renderHook(() => useAdmin());
    await waitForLoaded(result);
    const identityKeyA = "relay-1:0x00000000000000000000000000000000000000a1";
    const identityKeyB = "relay-2:0x00000000000000000000000000000000000000b2";

    await act(async () => {
      await result.current.handleBulkAction(
        [identityKeyA, identityKeyA, identityKeyB],
        "deny",
      );
    });

    const denyCalls = mockPost.mock.calls.filter(([, body]) => {
      return (body as { is_denied?: boolean }).is_denied === true;
    });
    expect(denyCalls).toHaveLength(2);
    expect(denyCalls).toEqual(
      expect.arrayContaining([
        [RELAY_API_PATHS.policy.leases, { identity_key: identityKeyA, is_denied: true }],
        [RELAY_API_PATHS.policy.leases, { identity_key: identityKeyB, is_denied: true }],
      ]),
    );
  });

  it("applies only the latest load when an older one answers last", async () => {
    let getCalls = 0;
    let resolveFirst: ((value: DeferredPolicyState) => void) | undefined;
    mockGet.mockImplementation((path: string) => {
      if (path !== RELAY_API_PATHS.policy.state) {
        throw new Error(`Unexpected GET path: ${path}`);
      }
      getCalls++;
      if (getCalls === 1) {
        return new Promise<DeferredPolicyState>((resolve) => {
          resolveFirst = resolve;
        }) as never;
      }
      return Promise.resolve({
        leases: [{ ...buildLease("0x00000000000000000000000000000000000000A1"), bps: 2048 }],
        policy: buildSettings(),
      } as never);
    });

    const { result } = renderHook(() => useAdmin());
    await act(async () => {
      await result.current.handleApproveStatus("relay-1:0x00000000000000000000000000000000000000a1", true);
    });
    expect(result.current.servers[0]?.bps).toBe(2048);

    await act(async () => {
      resolveFirst?.({ leases: [buildLease("0x00000000000000000000000000000000000000A1")], policy: buildSettings() });
    });

    expect(result.current.servers[0]?.bps).toBe(2048);
    expect(result.current.loading).toBe(false);
  });
});
