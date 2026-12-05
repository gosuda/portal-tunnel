import { describe, expect, it } from "vitest";

import {
  buildTunnelCommand,
  buildTunnelPreviewURL,
} from "@/lib/tunnelCommand";

describe("tunnelCommand", () => {
  it("keeps copied unix commands flat and directly pasteable", () => {
    const options = {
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

  it("quotes serve paths that contain spaces per OS", () => {
    const base = {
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
});
