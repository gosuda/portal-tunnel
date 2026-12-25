#!/usr/bin/env sh
set -eu

OS="$(uname -s)"
case "$OS" in
  Linux) PORTAL_OS="linux" ;;
  Darwin) PORTAL_OS="darwin" ;;
  *)
    echo "Unsupported OS: $OS" >&2
    exit 1
    ;;
esac

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) PORTAL_ARCH="amd64" ;;
  arm64|aarch64) PORTAL_ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

VERSION="${PORTAL_INSTALL_VERSION:-@PORTAL_VERSION@}"
case "$VERSION" in
  *[!a-zA-Z0-9.+-]*) valid_tag=false ;;
  v[0-9]*) valid_tag=true ;;
  *) valid_tag=false ;;
esac
if [ "$valid_tag" != true ]; then
  echo "Set PORTAL_INSTALL_VERSION to an exact release tag such as v2.8.0." >&2
  exit 1
fi
PUBLISHER="${PORTAL_RELEASE_BASE_URL:-https://github.com/gosuda/portal-tunnel/releases}"
case "$PUBLISHER" in
  https://*) ;;
  *) echo "PORTAL_RELEASE_BASE_URL must be an HTTPS release publisher." >&2; exit 1 ;;
esac
RELEASE_URL="${PUBLISHER%/}/download/$VERSION"
BASE_URL="${BASE_URL:-$RELEASE_URL}"
BIN_SUFFIX="portal-$PORTAL_OS-$PORTAL_ARCH"
ENCODED_VERSION="$(printf '%s' "$VERSION" | sed 's/+/%2B/g')"
if [ -n "${BIN_PATH_PREFIX:-}" ]; then
  BIN_URL="${BIN_URL:-${BASE_URL%/}/$BIN_PATH_PREFIX/$PORTAL_OS-$PORTAL_ARCH?version=$ENCODED_VERSION}"
else
  BIN_URL="${BIN_URL:-${BASE_URL%/}/$BIN_SUFFIX}"
fi
PUBLISHED_CHECKSUM="$RELEASE_URL/$BIN_SUFFIX.sha256"
CHECKSUM_URL="${CHECKSUM_URL:-$PUBLISHED_CHECKSUM}"
case "$CHECKSUM_URL" in
  "$PUBLISHED_CHECKSUM") ;;
  file:///*)
    case "${CHECKSUM_URL#file://}" in
      */"$VERSION/$BIN_SUFFIX.sha256"|*/"$ENCODED_VERSION/$BIN_SUFFIX.sha256") ;;
      *) echo "Expected a local checksum ending in /$VERSION/$BIN_SUFFIX.sha256." >&2; exit 1 ;;
    esac ;;
  *) echo "Use the tagged publisher checksum or a trusted local checksum file." >&2; exit 1 ;;
esac
RELAY_URL="${RELAY_URL:-https://your-relay.example.com}"

is_local_https_url() {
  case "$1" in
    https://*) ;;
    *) return 1 ;;
  esac

  URL_HOSTPORT="${1#https://}"
  URL_HOSTPORT="${URL_HOSTPORT%%/*}"
  URL_HOSTPORT="${URL_HOSTPORT%%\?*}"
  URL_HOSTPORT="${URL_HOSTPORT%%#*}"

  case "$URL_HOSTPORT" in
    \[::1\]:*)
      URL_HOST="[::1]"
      URL_PORT="${URL_HOSTPORT#\[::1\]:}"
      ;;
    \[::1\])
      URL_HOST="[::1]"
      URL_PORT=""
      ;;
    *:*)
      URL_HOST="${URL_HOSTPORT%%:*}"
      URL_PORT="${URL_HOSTPORT#*:}"
      ;;
    *)
      URL_HOST="$URL_HOSTPORT"
      URL_PORT=""
      ;;
  esac

  case "$URL_PORT" in
    *[!0-9]*) return 1 ;;
  esac

  case "$URL_HOST" in
    localhost|127.0.0.1|\[::1\]|*.localhost)
      return 0
      ;;
  esac
  return 1
}

download_url() {
  if is_local_https_url "$1"; then
    curl --proto '=https' --proto-redir '=https' -k -fsSL -o "$2" -- "$1"
    return
  fi
  curl --proto '=https,http,file' --proto-redir '=https,http' -fsSL -o "$2" -- "$1"
}

TMPDIR="${TMPDIR:-/tmp}"
WORKDIR="$(mktemp -d "$TMPDIR/portal-install.XXXXXX" 2>/dev/null || mktemp -d -t portal-install)"
BIN_PATH="$WORKDIR/portal"
cleanup() {
  if [ -n "${TMP_INSTALL_PATH:-}" ]; then
    rm -f "$TMP_INSTALL_PATH"
  fi
  rm -rf "$WORKDIR"
}
trap cleanup EXIT INT TERM

echo "Downloading portal ($PORTAL_OS/$PORTAL_ARCH)..." >&2
download_url "$BIN_URL" "$BIN_PATH"

echo "Verifying SHA256 checksum..." >&2
curl --proto '=https,file' --proto-redir '=https' -fsSL -o "$WORKDIR/checksum" -- "$CHECKSUM_URL"
EXPECTED_SHA="$(LC_ALL=C awk -v name="$BIN_SUFFIX" '
  { sub(/\r$/, "") }
  NR == 1 && NF == 2 && $2 == name && length($1) == 64 && $1 !~ /[^0-9a-fA-F]/ { hash = tolower($1) }
  END { if (NR != 1 || hash == "") exit 1; print hash }
' "$WORKDIR/checksum")" || {
  echo "Expected a SHA-256 checksum for $BIN_SUFFIX from $CHECKSUM_URL." >&2
  exit 1
}

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "$BIN_PATH" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "$BIN_PATH" | awk '{print $1}')"
else
  echo "No SHA256 checksum tool found (need sha256sum or shasum)." >&2
  exit 1
fi
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "Checksum mismatch for portal binary. Aborting (fail-closed)." >&2
  exit 1
fi

pick_install_path() {
  EXISTING="$(command -v portal 2>/dev/null || true)"
  if [ -n "$EXISTING" ]; then
    EXISTING_DIR="$(dirname "$EXISTING")"
    if [ -d "$EXISTING_DIR" ] && [ -w "$EXISTING_DIR" ]; then
      printf '%s\n' "$EXISTING"
      return 0
    fi
  fi

  if [ -n "${HOME:-}" ]; then
    for DIR in "$HOME/.local/bin" "$HOME/bin"; do
      mkdir -p "$DIR" 2>/dev/null || true
      if [ -d "$DIR" ] && [ -w "$DIR" ]; then
        printf '%s\n' "$DIR/portal"
        return 0
      fi
    done
  fi

  return 1
}

INSTALL_PATH="$(pick_install_path)" || {
  echo "No writable install directory found. Ensure an existing portal install is writable or create \$HOME/.local/bin or \$HOME/bin." >&2
  exit 1
}

INSTALL_DIR="$(dirname "$INSTALL_PATH")"
TMP_INSTALL_PATH="$(mktemp "$INSTALL_DIR/.portal.tmp.XXXXXX")"
cp "$BIN_PATH" "$TMP_INSTALL_PATH"
chmod +x "$TMP_INSTALL_PATH"
mv -f "$TMP_INSTALL_PATH" "$INSTALL_PATH"
TMP_INSTALL_PATH=""

echo "Installed portal to $INSTALL_PATH" >&2

case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    PROFILE_PATH=""
    if [ -n "${HOME:-}" ]; then
      SHELL_NAME="${SHELL:-}"
      SHELL_NAME="${SHELL_NAME##*/}"
      case "$SHELL_NAME" in
        zsh) PROFILE_PATH="$HOME/.zshrc" ;;
        bash) PROFILE_PATH="$HOME/.bashrc" ;;
        *) PROFILE_PATH="$HOME/.profile" ;;
      esac
    fi

    if [ -n "$PROFILE_PATH" ]; then
      mkdir -p "$(dirname "$PROFILE_PATH")" 2>/dev/null || true
      if [ ! -f "$PROFILE_PATH" ] || ! grep -F "$INSTALL_DIR" "$PROFILE_PATH" >/dev/null 2>&1; then
        {
          printf '\n# Added by Portal installer\n'
          printf 'export PATH="%s:$PATH"\n' "$INSTALL_DIR"
        } >> "$PROFILE_PATH" || PROFILE_PATH=""
      fi
    fi

    if [ -n "$PROFILE_PATH" ]; then
      echo "Added $INSTALL_DIR to PATH in $PROFILE_PATH" >&2
      echo "Open a new shell or run: export PATH=\"$INSTALL_DIR:\$PATH\"" >&2
    else
      echo "Warning: $INSTALL_DIR is not on PATH. Add it before running 'portal expose 3000'." >&2
    fi
    ;;
esac

echo "Next step:" >&2
echo "  portal expose 3000 --relays $RELAY_URL" >&2
