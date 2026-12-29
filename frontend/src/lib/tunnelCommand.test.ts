import { fireEvent, render, screen } from "@testing-library/react";
import { createElement } from "react";
import { describe, expect, it } from "vitest";

import { TunnelCommandForm } from "@/components/TunnelCommandForm";
import { classifyShareInput } from "@/lib/shareLink";
import {
  buildTunnelCommand,
  buildTunnelPreviewURL,
  DEFAULT_TUNNEL_AUTH,
} from "@/lib/tunnelCommand";

describe("tunnelCommand", () => {
  it("disables UDP and omits both flags for URL and file targets, then restores the port settings", () => {
    render(createElement(TunnelCommandForm));
    const selectTarget = (name: RegExp) =>
      fireEvent.click(screen.getByRole("button", { name }));
    const udp = () => screen.getByRole("checkbox", { name: /Enable UDP transport/ });
    const command = () => screen.getByText(/^portal expose /).textContent;

    selectTarget(/^Port\b/);
    fireEvent.click(screen.getByRole("button", { name: "Advanced options" }));
    fireEvent.click(udp());
    fireEvent.change(screen.getByPlaceholderText("3000"), { target: { value: "5353" } });
    expect(command()).toContain("--udp --udp-addr 5353");

    for (const [button, target] of [
      [/^URL\b/, "http://localhost:3000/"],
      [/^File\b/, "--serve index.html"],
    ] as const) {
      selectTarget(button);
      expect(udp()).toHaveProperty("disabled", true);
      expect(udp()).toHaveProperty("checked", false);
      expect(screen.queryByDisplayValue("5353")).toBeNull();
      expect(command()).toContain(`portal expose ${target}`);
      expect(command()).not.toContain("--udp");
    }

    selectTarget(/^Port\b/);
    expect(udp()).toHaveProperty("disabled", false);
    expect(udp()).toHaveProperty("checked", true);
    expect(screen.getByDisplayValue("5353")).toBeTruthy();
    expect(command()).toContain("--udp --udp-addr 5353");
  });

  it("keeps sign-in arguments and omits both UDP flags for an authenticated port", () => {
    const share = classifyShareInput("localhost:3000");
    const command = buildTunnelCommand({
      currentOrigin: "https://localhost",
      target: share.target,
      shareKind: share.kind,
      servePath: share.path,
      name: "",
      relayUrls: [],
      discovery: true,
      thumbnailURL: "",
      os: "unix",
      enableUDP: true,
      udpPort: "5353",
      auth: { ...DEFAULT_TUNNEL_AUTH, method: "credential" },
    });

    expect(command).toContain("portal expose localhost:3000 --auth credential");
    expect(command).not.toContain("--udp");
  });

  it("keeps copied unix commands flat and directly pasteable", () => {
    const options = {
      currentOrigin: "https://localhost",
      target: "3000",
      name: "My App",
      relayUrls: ["https://localhost"],
      discovery: true,
      thumbnailURL: "",
      os: "unix" as const,
    };

    const command = buildTunnelCommand(options);

    expect(command).toBe(
      [
        `bash -o pipefail -c 'curl -fsSL https://github.com/gosuda/portal-tunnel/releases/latest/download/install.sh | bash' && export PATH="$HOME/.local/bin:$HOME/bin:$PATH" &&`,
        "portal expose 3000 --name my-app --relays https://localhost",
      ].join("\n")
    );
    expect(command).not.toContain(" \\\n");
    expect(command).not.toContain("\n  --name");
  });

  it("keeps Windows commands flat with their install prelude", () => {
    const options = {
      currentOrigin: "https://relay.example.com",
      target: "localhost:3000",
      name: "my-app",
      relayUrls: ["https://relay.example.com"],
      discovery: false,
      thumbnailURL: "https://example.com/thumb.png",
      os: "windows" as const,
    };

    expect(buildTunnelCommand(options)).toBe(
      [
        `$ProgressPreference = 'SilentlyContinue';`,
        `irm https://github.com/gosuda/portal-tunnel/releases/latest/download/install.ps1 -ErrorAction Stop | iex -ErrorAction Stop;`,
        `portal expose localhost:3000 --name my-app --relays https://relay.example.com --discovery=false --thumbnail https://example.com/thumb.png`,
      ].join("\n")
    );
  });

  it("serves a static path with --serve for file share links", () => {
    const options = {
      currentOrigin: "https://localhost",
      target: "",
      name: "my-app",
      relayUrls: ["https://localhost"],
      discovery: true,
      thumbnailURL: "",
      os: "unix" as const,
      shareKind: "file" as const,
      servePath: "/Users/me/site/main.html",
    };

    expect(buildTunnelCommand(options)).toBe(
      [
        `bash -o pipefail -c 'curl -fsSL https://github.com/gosuda/portal-tunnel/releases/latest/download/install.sh | bash' && export PATH="$HOME/.local/bin:$HOME/bin:$PATH" &&`,
        "portal expose --serve /Users/me/site/main.html --name my-app --relays https://localhost",
      ].join("\n")
    );
  });

  it("quotes an option-like serve path as one shell token", () => {
    const command = buildTunnelCommand({
      currentOrigin: "https://localhost",
      target: "",
      name: "my-app",
      relayUrls: ["https://localhost"],
      discovery: false,
      thumbnailURL: "",
      os: "unix",
      shareKind: "file",
      servePath: "-my site",
    });
    expect(command).toContain("portal expose '--serve=-my site' --name my-app");
    expect(command).not.toContain("--serve='-my site'");
  });

  it("quotes serve paths that contain spaces per OS", () => {
    const base = {
      currentOrigin: "https://relay.example.com",
      target: "",
      name: "my-app",
      relayUrls: ["https://relay.example.com"],
      discovery: true,
      thumbnailURL: "",
      shareKind: "file" as const,
    };

    expect(
      buildTunnelCommand({
        ...base,
        os: "unix",
        servePath: "/Users/me/my site/main.html",
      })
    ).toContain("portal expose --serve '/Users/me/my site/main.html' --name my-app");

    expect(
      buildTunnelCommand({
        ...base,
        os: "windows",
        servePath: "C:\\Users\\me\\site\\main.html",
      })
    ).toContain(`portal expose --serve 'C:\\Users\\me\\site\\main.html' --name my-app`);
  });

  it("omits --name and returns empty preview URL when name is blank", () => {
    const options = {
      currentOrigin: "https://localhost",
      target: "3000",
      name: "",
      relayUrls: ["https://localhost"],
      discovery: true,
      thumbnailURL: "",
      os: "unix" as const,
    };

    const command = buildTunnelCommand(options);
    expect(command).toBe(
      [
        `bash -o pipefail -c 'curl -fsSL https://github.com/gosuda/portal-tunnel/releases/latest/download/install.sh | bash' && export PATH="$HOME/.local/bin:$HOME/bin:$PATH" &&`,
        "portal expose 3000 --relays https://localhost",
      ].join("\n")
    );
    expect(command).not.toContain("--name");

    expect(buildTunnelPreviewURL("https://localhost", "")).toBe("");
    expect(buildTunnelPreviewURL("https://portal.example.com", "   ")).toBe("");
  });

  it("uses -fsSL for public relays and guards option-like targets behind --", () => {
    const command = buildTunnelCommand({
      currentOrigin: "https://relay.example.com",
      target: "--serve=.",
      name: "my-app",
      relayUrls: ["https://relay.example.com"],
      discovery: true,
      thumbnailURL: "",
      os: "unix",
    });

    expect(command).toBe(
      [
        `bash -o pipefail -c 'curl -fsSL https://github.com/gosuda/portal-tunnel/releases/latest/download/install.sh | bash' && export PATH="$HOME/.local/bin:$HOME/bin:$PATH" &&`,
        "portal expose --name my-app --relays https://relay.example.com -- --serve=.",
      ].join("\n")
    );
  });
});
