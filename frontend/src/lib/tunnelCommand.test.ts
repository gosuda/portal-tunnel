import { act, fireEvent, render, screen } from "@testing-library/react";
import { createElement } from "react";
import { describe, expect, it, vi } from "vitest";

import { TunnelCommandForm } from "@/components/TunnelCommandForm";
import { classifyShareInput } from "../../../shared/tunnel/share-input";
import { buildTunnelCommandParts } from "@/lib/tunnelCommand";

describe("tunnelCommand", () => {
  it("updates generated command across target presets, name, and platform toggle", () => {
    const { container } = render(createElement(TunnelCommandForm));
    const selectButton = (name: RegExp) =>
      fireEvent.click(screen.getByRole("button", { name }));
    const command = () => container.querySelector("pre")?.textContent ?? "";

    expect(command()).toContain("portal expose 3000");

    selectButton(/^URL\b/);
    expect(command()).toContain("portal expose http://localhost:3000/");

    selectButton(/^File\b/);
    expect(command()).toContain("portal expose --serve index.html");

    selectButton(/^Port\b/);
    fireEvent.change(screen.getByPlaceholderText("my-app"), {
      target: { value: "My App" },
    });
    expect(command()).toContain("portal expose 3000 --name my-app");

    selectButton(/^Windows$/);
    expect(screen.getByText(/install\.ps1/)).toBeTruthy();
  });

  it("copies the current platform prelude and expose command on separate lines", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    try {
      render(createElement(TunnelCommandForm));
      fireEvent.click(screen.getByRole("button", { name: /^Windows$/ }));
      fireEvent.click(screen.getByRole("button", { name: /^File\b/ }));
      await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: "Copy command" }));
      });
      const origin = window.location.origin;
      expect(writeText).toHaveBeenCalledWith([
        `$ProgressPreference = 'SilentlyContinue';`,
        `irm https://github.com/gosuda/portal-tunnel/releases/latest/download/install.ps1 -ErrorAction Stop | iex -ErrorAction Stop;`,
        `portal expose --serve index.html --relays ${origin}`,
      ].join("\n"));
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("keeps copied unix commands flat and directly pasteable", () => {
    const { command } = buildTunnelCommandParts({
      currentOrigin: "https://localhost",
      share: classifyShareInput("3000"),
      name: "My App",
      os: "unix",
    });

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
    expect(
      buildTunnelCommandParts({
        currentOrigin: "https://relay.example.com",
        share: classifyShareInput("localhost:3000"),
        name: "my-app",
        os: "windows",
      }).command
    ).toBe(
      [
        `$ProgressPreference = 'SilentlyContinue';`,
        `irm https://github.com/gosuda/portal-tunnel/releases/latest/download/install.ps1 -ErrorAction Stop | iex -ErrorAction Stop;`,
        `portal expose localhost:3000 --name my-app --relays https://relay.example.com`,
      ].join("\n")
    );
  });

  it("serves a static path with --serve for file share links", () => {
    expect(
      buildTunnelCommandParts({
        currentOrigin: "https://localhost",
        share: classifyShareInput("/Users/me/site/main.html"),
        name: "my-app",
        os: "unix",
      }).command
    ).toBe(
      [
        `bash -o pipefail -c 'curl -fsSL https://github.com/gosuda/portal-tunnel/releases/latest/download/install.sh | bash' && export PATH="$HOME/.local/bin:$HOME/bin:$PATH" &&`,
        "portal expose --serve /Users/me/site/main.html --name my-app --relays https://localhost",
      ].join("\n")
    );
  });

  it("quotes an option-like serve path as one shell token", () => {
    const { command } = buildTunnelCommandParts({
      currentOrigin: "https://localhost",
      share: { kind: "file", target: "", path: "-my site" },
      name: "my-app",
      os: "unix",
    });
    expect(command).toContain("portal expose '--serve=-my site' --name my-app");
    expect(command).not.toContain("--serve='-my site'");
  });

  it("quotes serve paths that contain spaces per OS", () => {
    const base = {
      currentOrigin: "https://relay.example.com",
      name: "my-app",
    };

    expect(
      buildTunnelCommandParts({
        ...base,
        os: "unix",
        share: classifyShareInput("/Users/me/my site/main.html"),
      }).command
    ).toContain("portal expose --serve '/Users/me/my site/main.html' --name my-app");

    expect(
      buildTunnelCommandParts({
        ...base,
        os: "windows",
        share: classifyShareInput("C:\\Users\\me\\site\\main.html"),
      }).command
    ).toContain(`portal expose --serve 'C:\\Users\\me\\site\\main.html' --name my-app`);
  });

  it("omits --name when name is blank", () => {
    const { command } = buildTunnelCommandParts({
      currentOrigin: "https://localhost",
      share: classifyShareInput("3000"),
      name: "",
      os: "unix",
    });

    expect(command).toBe(
      [
        `bash -o pipefail -c 'curl -fsSL https://github.com/gosuda/portal-tunnel/releases/latest/download/install.sh | bash' && export PATH="$HOME/.local/bin:$HOME/bin:$PATH" &&`,
        "portal expose 3000 --relays https://localhost",
      ].join("\n")
    );
    expect(command).not.toContain("--name");
  });

  it("uses -fsSL for public relays and guards option-like targets behind --", () => {
    const { command } = buildTunnelCommandParts({
      currentOrigin: "https://relay.example.com",
      share: classifyShareInput("--serve=."),
      name: "my-app",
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
