"""Install the selected release from a Portal relay or an offline asset directory."""

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlencode, urlsplit
from urllib.request import urlopen


def release_assets(tag, metadata, names):
    if metadata is not None:
        release = json.loads(metadata.read_bytes())
    else:
        url = "https://api.github.com/repos/gosuda/portal-tunnel/releases/tags/" + tag
        with urlopen(url, timeout=30) as response:
            if urlsplit(response.geturl())[:2] != urlsplit(url)[:2]:
                raise ValueError("release metadata redirected away from the trusted publisher")
            release = json.load(response)

    if release.get("tag_name") != tag:
        raise ValueError(f"release metadata does not describe {tag}")
    assets = {}
    for name in names:
        matches = [asset for asset in release["assets"] if asset["name"] == name]
        if len(matches) != 1:
            raise ValueError(f"expected one asset named {name} in {tag}")
        asset = matches[0]
        digest = re.fullmatch(r"sha256:([0-9a-fA-F]{64})", asset.get("digest") or "")
        size = asset.get("size")
        if not digest or type(size) is not int or size < 0:
            raise ValueError(f"missing SHA-256 digest or size for {name} in {tag}")
        assets[name] = (digest[1].lower(), size)
    return assets


def stage_asset(source, destination, expected_digest, expected_size):
    digest = hashlib.sha256()
    remaining = expected_size
    with source, destination.open("xb") as output:
        while chunk := source.read(min(1024 * 1024, remaining + 1)):
            remaining -= len(chunk)
            if remaining < 0:
                raise ValueError(f"size mismatch for {destination.name}")
            digest.update(chunk)
            output.write(chunk)
    if remaining or digest.hexdigest() != expected_digest:
        raise ValueError(f"SHA-256 or size mismatch for {destination.name}")


def install(args):
    if not re.fullmatch(r"v[0-9][A-Za-z0-9.+-]*", args.version):
        raise ValueError("an exact release tag such as v2.8.0 is required")
    system = platform.system().lower()
    machine = platform.machine()
    if system == "windows":
        machine = os.environ.get("PROCESSOR_ARCHITEW6432") or machine
    architectures = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
    arch = architectures.get(machine.lower())
    if system not in ("darwin", "linux", "windows") or not arch:
        raise ValueError(f"unsupported platform: {system}/{machine}")

    windows = system == "windows"
    script = "install.ps1" if windows else "install.sh"
    slug = f"{system}-{arch}"
    binary = f"portal-{slug}" + (".exe" if windows else "")
    expected = release_assets(args.version, args.metadata, (script, binary))
    query = urlencode({"version": args.version})
    mirror = args.source.rstrip("/")
    local = Path(args.source).is_dir()
    if not local:
        url = urlsplit(mirror)
        if (url.scheme not in ("http", "https") or not url.hostname
                or url.username is not None or url.query or url.fragment):
            raise ValueError("supply a relay URL or an existing offline directory")

    with tempfile.TemporaryDirectory(prefix="portal-install-") as temporary:
        work = Path(temporary).resolve() / args.version
        work.mkdir()
        for name, endpoint in ((script, f"api/{script}"), (binary, f"api/install/bin/{slug}")):
            if local:
                source = (Path(args.source) / name).open("rb")
            else:
                source = urlopen(f"{mirror}/{endpoint}?{query}", timeout=60)
            stage_asset(source, work / name, *expected[name])

        # Pass only the checked local bytes to the release's platform installer.
        checksum = work / (binary + ".sha256")
        checksum.write_bytes(f"{expected[binary][0]}  {binary}\n".encode("ascii"))
        env = dict(os.environ, PORTAL_INSTALL_VERSION=args.version,
                   BIN_URL=(work / binary).as_uri(), CHECKSUM_URL=checksum.as_uri())
        if not local:
            env["RELAY_URL"] = mirror
        if windows:
            powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
            command = [str(powershell), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"]
        else:
            command = ["/bin/sh"]
        subprocess.run([*command, str(work / script)], cwd=work, env=env, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", help="relay URL or local directory of release assets")
    parser.add_argument("--version", required=True, help="exact publisher release tag")
    parser.add_argument("--metadata", type=Path,
                        help="trusted release JSON from a private publisher or for offline installation")
    try:
        install(parser.parse_args())
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        sys.exit(f"Portal installation failed: {error}")
