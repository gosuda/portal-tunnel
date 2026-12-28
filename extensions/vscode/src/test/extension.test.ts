import * as assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { copyFile, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { describe, it } from "node:test";
import { promisify } from "node:util";

import {
  buildCommand,
  resolveTunnelInstallerURL,
  validateRelayUrl,
  validateHost,
} from "../command";

describe("Portal commands", () => {
  it("validateRelayUrl accepts only https URLs", () => {
    assert.strictEqual(validateRelayUrl("https://relay.example.com"), undefined);
    assert.strictEqual(validateRelayUrl("http://relay.example.com"), "Portal relay URLs must use https://");
    assert.strictEqual(validateRelayUrl("not-a-url"), "Enter a valid https:// URL");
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
    assert.ok(windows.includes("& $InstallPath expose --name my-app -- 'http://[::1]:8080/'"), windows);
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

  it("buildCommand runs the PowerShell release installer on windows", () => {
    const command = buildCommand({
      host: "localhost:3000",
      name: "my-app",
      relayList: "https://relay.example.com",
      thumbnail: "https://example.com/thumb.png",
    }, {
      platform: "win32",
      arch: "x64",
    });

    assert.match(command, /irm https:\/\/github\.com\/gosuda\/portal-tunnel\/releases\/latest\/download\/install\.ps1 \| iex/);
    assert.match(command, /& \$InstallPath expose --name my-app --relays https:\/\/relay\.example\.com --thumbnail https:\/\/example\.com\/thumb\.png -- localhost:3000/);
  });

  it("launches the Windows installer's chosen PATH binary even with a stale default copy", async (t) => {
    const shell = process.platform === "win32" ? "powershell.exe" : "pwsh";
    const run = promisify(execFile);
    const dir = await mkdtemp(join(tmpdir(), "portal launch "));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const tools = join(dir, "custom tools");
    const installed = join(tools, "portal.exe");
    const fallback = join(dir, "portal", "bin");
    await mkdir(tools);
    await copyFile(process.execPath, installed);
    await writeFile(join(dir, "expose"), "process.stdout.write(JSON.stringify([process.execPath, ...process.argv.slice(2)]));");
    await writeFile(join(dir, "install.ps1"), "$InstallPath = (Get-Command portal.exe -CommandType Application -ErrorAction Stop).Source");

    const command = buildCommand(
      { host: "localhost:3000", name: "", relayList: "", thumbnail: "" },
      { platform: "win32", arch: "x64" }
    );
    const fetch = `irm ${resolveTunnelInstallerURL("win32", "x64")}`;
    assert.ok(command.includes(fetch));
    const offline = command.replace(fetch, "Get-Content -Raw -LiteralPath ./install.ps1");
    const options = {
      cwd: dir,
      timeout: 15000,
      env: { ...process.env, LOCALAPPDATA: dir, PATH: tools + delimiter + process.env.PATH },
    };
    for (const stale of [false, true]) {
      if (stale) {
        await mkdir(fallback, { recursive: true });
        await copyFile(process.execPath, join(fallback, "portal.exe"));
      }
      try {
        const { stdout } = await run(shell, ["-NoProfile", "-NonInteractive", "-Command", offline], options);
        assert.deepEqual(JSON.parse(stdout), [installed, "--", "localhost:3000"]);
      } catch (error) {
        if (process.platform !== "win32" && (error as NodeJS.ErrnoException).code === "ENOENT") {
          return t.skip("PowerShell is not installed");
        }
        throw error;
      }
    }
  });
});
