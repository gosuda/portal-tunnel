import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { describe, it } from "node:test";

import {
  buildCommand,
  formatToken,
  normalizeExposeName,
  normalizeRelayURL,
  resolveTunnelInstallerURL,
  validateName,
  validateRelayUrl,
  validateThumbnailUrl,
  validateHost,
} from "../command";

interface TunnelInputVectors {
  exposeName: { input: string; expected: string }[];
  shellToken: { value: string; unix: string; windows: string }[];
  relayURL: { input: string; expected: string; valid: boolean }[];
}

const sharedVectors = JSON.parse(
  fs.readFileSync(
    path.resolve(process.cwd(), "../../shared/tunnel/vectors.json"),
    "utf8"
  )
) as TunnelInputVectors;

describe("Portal commands", () => {
  it("validateRelayUrl follows the shared relay normalization vectors", () => {
    for (const row of sharedVectors.relayURL) {
      const actual = validateRelayUrl(row.input);
      if (row.valid) {
        assert.strictEqual(actual, undefined, row.input);
        assert.strictEqual(normalizeRelayURL(row.input), row.expected, row.input);
      } else {
        assert.notStrictEqual(actual, undefined, row.input);
      }
    }
  });

  it("validateHost accepts supported local targets", () => {
    for (const host of [
      "3000",
      ":3000",
      "localhost:3000",
      "127.0.0.1:8080",
      "[::1]:8080",
      "::1",
      "[fe80::1%eth0]:8080",
      "http://[fe80::1%25eth0]:8080",
      "https://[::1]:8443/",
      "http://localhost:3000/",
    ]) {
      assert.strictEqual(validateHost(host), undefined, host);
    }
  });

  it("validateHost rejects empty and option-like targets", () => {
    for (const host of [
      "",
      "   ",
      "--serve=.",
      " --serve=. ",
      "-h",
    ]) {
      assert.notStrictEqual(validateHost(host), undefined, host);
    }
  });

  it("buildCommand rejects a flag-like host instead of launching it", () => {
    for (const platform of ["linux", "win32"] as const) {
      assert.throws(
        () => buildCommand({
          host: "--serve=.",
          name: "",
          relayList: "https://relay.example.com",
          thumbnail: "",
        }, { platform, arch: "x64" }),
        /Invalid tunnel host/
      );
    }
  });

  it("buildCommand keeps a complex target after the option terminator", () => {
    const opts = {
      host: "http://[::1]:8080/",
      name: "my-app",
      relayList: "",
      thumbnail: "",
    };
    const unix = buildCommand(opts, { platform: "linux", arch: "x64" });
    const windows = buildCommand(opts, { platform: "win32", arch: "x64" });

    assert.ok(unix.includes("\"$PORTAL_BIN\" expose --name my-app -- 'http://[::1]:8080/'"), unix);
    assert.ok(windows.includes("& $PortalBin expose --name my-app -- 'http://[::1]:8080/'"), windows);
  });

  it("resolveTunnelInstallerURL maps supported platforms to release installers", () => {
    assert.strictEqual(
      resolveTunnelInstallerURL("darwin", "x64"),
      "https://github.com/gosuda/portal-tunnel/releases/latest/download/install.sh"
    );
    assert.strictEqual(
      resolveTunnelInstallerURL("win32", "arm64"),
      "https://github.com/gosuda/portal-tunnel/releases/latest/download/install.ps1"
    );
    assert.strictEqual(resolveTunnelInstallerURL("linux", "ia32"), undefined);
    assert.strictEqual(resolveTunnelInstallerURL("freebsd", "x64"), undefined);
  });

  it("buildCommand omits --name when empty and runs the unix release installer", () => {
    const command = buildCommand({
      host: "localhost:3000",
      name: "",
      relayList: "https://relay.example.com",
      thumbnail: "",
    }, {
      platform: "linux",
      arch: "x64",
    });

    assert.match(command, /curl -fsSL https:\/\/github\.com\/gosuda\/portal-tunnel\/releases\/latest\/download\/install\.sh -o "\$PORTAL_INSTALLER"/);
    assert.match(command, /sh "\$PORTAL_INSTALLER"/);
    assert.match(command, /PORTAL_BIN="\$\(command -v portal 2>\/dev\/null \|\| true\)"/);
    assert.match(command, /"\$PORTAL_BIN" expose --relays https:\/\/relay\.example\.com -- localhost:3000/);
    assert.doesNotMatch(command, /--name/);
  });

  it("buildCommand can use the default public registry without --relays", () => {
    const command = buildCommand({
      host: "localhost:3000",
      name: "",
      relayList: "",
      thumbnail: "",
    }, {
      platform: "linux",
      arch: "x64",
    });

    assert.doesNotMatch(command, /--relays/);
    assert.doesNotMatch(command, /--name/);
    assert.match(command, /"\$PORTAL_BIN" expose -- localhost:3000/);
  });

  it("buildCommand installs on windows only when elevated, else names the elevated install", () => {
    const command = buildCommand({
      host: "localhost:3000",
      name: "my-app",
      relayList: "https://relay.example.com",
      thumbnail: "https://example.com/thumb.png",
    }, {
      platform: "win32",
      arch: "x64",
    });

    assert.match(command, /\$PortalBin = Join-Path \$PortalProgramFiles 'Portal\\bin\\portal\.exe'/);
    assert.doesNotMatch(command, /\$env:ProgramFiles/);
    assert.match(command, /\$PortalAdmin = \(\[Security\.Principal\.WindowsPrincipal\]\[Security\.Principal\.WindowsIdentity\]::GetCurrent\(\)\)\.IsInRole\(\[Security\.Principal\.WindowsBuiltInRole\]::Administrator\)/);
    assert.match(command, /if \(-not \(Test-Path \$PortalBin\)\) \{ if \(\$PortalAdmin\) \{ irm https:\/\/github\.com\/gosuda\/portal-tunnel\/releases\/latest\/download\/install\.ps1 \| iex \} else \{ throw 'Portal is not installed\. Run PowerShell as administrator, then install it:/);
    assert.match(command, /& \$PortalBin expose --name my-app --relays https:\/\/relay\.example\.com --thumbnail https:\/\/example\.com\/thumb\.png -- localhost:3000/);
  });

  it("matches shared exposeName and shellToken vectors", () => {
    for (const row of sharedVectors.exposeName) {
      assert.strictEqual(normalizeExposeName(row.input), row.expected, row.input);
    }
    for (const row of sharedVectors.shellToken) {
      assert.strictEqual(formatToken(row.value, "unix"), row.unix, row.value);
      assert.strictEqual(formatToken(row.value, "windows"), row.windows, row.value);
    }
  });

  it("buildCommand validates and canonicalizes relay lists", () => {
    for (const relayList of [
      "http://relay.example.com",
      "https://user:pass@relay.example.com",
      "https://relay.example.com:0",
    ]) {
      assert.throws(
        () => buildCommand({
          host: "localhost:3000",
          name: "",
          relayList,
          thumbnail: "",
        }, { platform: "linux", arch: "x64" }),
        /Invalid relay URL list/,
        relayList
      );
    }

    const command = buildCommand({
      host: "localhost:3000",
      name: "",
      relayList: "https://relay.example.com/,relay.example.com/relay",
      thumbnail: "",
    }, { platform: "linux", arch: "x64" });
    assert.match(command, /--relays https:\/\/relay\.example\.com --/);
  });

  it("quotes comma-separated relay lists on Windows PowerShell", () => {
    const command = buildCommand({
      host: "localhost:3000",
      name: "My App",
      relayList: "https://relay-a.example.com,https://relay-b.example.com",
      thumbnail: "",
    }, {
      platform: "win32",
      arch: "x64",
    });

    assert.ok(
      command.includes("& $PortalBin expose --name my-app --relays 'https://relay-a.example.com,https://relay-b.example.com' -- localhost:3000"),
      command
    );
  });

  it("rejects canonical-shaped service names and non-http(s) thumbnail URLs", () => {
    const canonical = "a".repeat(40);
    assert.notStrictEqual(validateName(canonical), undefined);
    assert.strictEqual(validateName(""), undefined);
    assert.strictEqual(validateName("my-app"), undefined);
    assert.throws(
      () => buildCommand({
        host: "localhost:3000",
        name: canonical,
        relayList: "",
        thumbnail: "",
      }, { platform: "linux", arch: "x64" }),
      /Invalid tunnel name/
    );

    assert.notStrictEqual(validateThumbnailUrl("javascript:alert(1)"), undefined);
    assert.strictEqual(validateThumbnailUrl("https://example.com/a.png"), undefined);
    assert.throws(
      () => buildCommand({
        host: "localhost:3000",
        name: "",
        relayList: "",
        thumbnail: "javascript:alert(1)",
      }, { platform: "linux", arch: "x64" }),
      /Invalid thumbnail URL/
    );
  });
});
