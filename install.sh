#!/bin/sh
set -eu

REPO="mikan-919/localscale"
BRANCH="main"
BIN_NAME="localscale"
INSTALL_DIR="${LOCALSCALE_INSTALL_DIR:-$HOME/.local/bin}"
FROM_SOURCE=0

usage() {
  cat <<'EOF'
Install localscale (zero-dependency Rust MCP server with built-in Tailscale).

Usage:
  install.sh [OPTIONS]

Options:
  --dir <DIR>       Install directory (default: ~/.local/bin, env: LOCALSCALE_INSTALL_DIR)
  --from-source     Skip GitHub Releases and build from source
  -h, --help        Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dir)
      if [ "$#" -lt 2 ]; then
        echo "error: --dir requires a value" >&2
        exit 2
      fi
      INSTALL_DIR="$2"
      shift 2
      ;;
    --from-source)
      FROM_SOURCE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

need_cmd() {
  command -v "$1" >/dev/null 2>&1
}

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux)  os_part="unknown-linux-gnu" ;;
    Darwin) os_part="apple-darwin" ;;
    *)      return 1 ;;
  esac
  case "$arch" in
    x86_64|amd64)  arch_part="x86_64" ;;
    aarch64|arm64) arch_part="aarch64" ;;
    *)             return 1 ;;
  esac
  echo "${arch_part}-${os_part}"
}

sha256_file() {
  if need_cmd sha256sum; then
    sha256sum "$1" | awk '{print $1}'
  elif need_cmd shasum; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif need_cmd openssl; then
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  else
    return 1
  fi
}

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

mkdir -p "$INSTALL_DIR"
DEST="$INSTALL_DIR/$BIN_NAME"

installed=0

# 1. Try prebuilt release tarball if available
if [ "$FROM_SOURCE" -eq 0 ] && need_cmd curl && need_cmd tar; then
  if target="$(detect_target 2>/dev/null)"; then
    base_url="https://github.com/${REPO}/releases/latest/download"
    asset_name="${BIN_NAME}-${target}.tar.gz"
    release_url="${base_url}/${asset_name}"
    checksums_url="${base_url}/SHA256SUMS.txt"
    if curl -fsSL "$release_url" -o "$TMP_DIR/release.tar.gz" 2>/dev/null; then
      if ! curl -fsSL "$checksums_url" -o "$TMP_DIR/SHA256SUMS.txt" 2>/dev/null; then
        echo "error: failed to download SHA256SUMS.txt from $checksums_url; aborting before extraction" >&2
        exit 1
      fi
      expected_sha="$(awk -v name="$asset_name" '
        {
          f = $2
          sub(/^\*/, "", f)
          if (f == name && $1 ~ /^[0-9a-fA-F]{64}$/) {
            print tolower($1)
            exit
          }
        }
      ' "$TMP_DIR/SHA256SUMS.txt")"
      if [ -z "$expected_sha" ]; then
        echo "error: SHA256SUMS.txt does not contain a valid SHA-256 entry for $asset_name; aborting before extraction" >&2
        exit 1
      fi
      if ! actual_sha="$(sha256_file "$TMP_DIR/release.tar.gz")"; then
        echo "error: no SHA-256 tool found (need sha256sum, shasum, or openssl) to verify $asset_name; aborting before extraction" >&2
        exit 1
      fi
      actual_sha="$(printf '%s' "$actual_sha" | tr 'A-F' 'a-f')"
      if [ "$actual_sha" != "$expected_sha" ]; then
        echo "error: SHA-256 checksum mismatch for $asset_name (expected $expected_sha, got $actual_sha); aborting before extraction" >&2
        exit 1
      fi
      echo "Verified SHA-256 checksum for $asset_name"
      tar -xzf "$TMP_DIR/release.tar.gz" -C "$TMP_DIR"
      if [ -f "$TMP_DIR/$BIN_NAME" ]; then
        cp "$TMP_DIR/$BIN_NAME" "$DEST"
        chmod 755 "$DEST"
        installed=1
        echo "Installed prebuilt binary to $DEST"
      fi
    fi
  fi
fi

# 2. Build from source (Cargo preferred, Nix fallback)
if [ "$installed" -eq 0 ]; then
  if need_cmd cargo; then
    echo "Building $BIN_NAME from source with cargo..."
    src_dir="$TMP_DIR/src"
    if need_cmd git; then
      git clone --depth 1 --branch "$BRANCH" "https://github.com/${REPO}.git" "$src_dir"
    elif need_cmd curl && need_cmd tar; then
      mkdir -p "$src_dir"
      curl -fsSL "https://github.com/${REPO}/archive/refs/heads/${BRANCH}.tar.gz" \
        | tar -xz -C "$src_dir" --strip-components=1
    else
      echo "error: git or curl+tar is required to fetch source" >&2
      exit 1
    fi

    cargo build --release --locked --manifest-path "$src_dir/Cargo.toml"
    cp "$src_dir/target/release/$BIN_NAME" "$DEST"
    chmod 755 "$DEST"
    installed=1
    echo "Installed $BIN_NAME to $DEST"
  elif need_cmd nix; then
    echo "Building $BIN_NAME from source with nix..."
    out_path="$(nix build "github:${REPO}/${BRANCH}" --no-link --print-out-paths)"
    cp "$out_path/bin/$BIN_NAME" "$DEST"
    chmod 755 "$DEST"
    installed=1
    echo "Installed $BIN_NAME to $DEST"
  else
    echo "error: neither cargo nor nix was found in PATH." >&2
    echo "Install Rust (https://rustup.rs) or Nix, then re-run this installer." >&2
    exit 1
  fi
fi

if ! need_cmd tailscale; then
  echo "Note: 'tailscale' CLI was not found in PATH. Install Tailscale or run with '--tailscale off'."
fi

case ":${PATH:-}:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    echo ""
    echo "Add $INSTALL_DIR to your PATH if needed:"
    echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
    ;;
esac

echo ""
echo "Done! Run:"
echo "  $BIN_NAME --root \"\$PWD\""
