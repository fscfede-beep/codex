#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

# Match the DotSlash release pinned in .github/workflows/Dockerfile.bazel.
# The mise GitHub backend's asset API request fails in the isolated sandbox.
install_dotslash() (
    local version=0.5.8 arch checksum archive
    arch=$(uname -m)
    case "$(uname -s):$arch" in
        Linux:x86_64) checksum=3905bd406a0b4cc5fbe69843dca96fc7937fed6109164a6d56335fbf61187120 ;;
        Linux:aarch64) checksum=70aeb5c4642f3887e17252ef140b80c5bad95e697899cca5beadef40abdf4bec ;;
        *) echo "DotSlash setup supports Linux x86_64 and aarch64" >&2; exit 1 ;;
    esac

    archive=$(mktemp -d)
    trap 'rm -rf -- "$archive"' EXIT
    curl -fsSL --retry 3 --max-time 120 -o "$archive/dotslash.tar.gz" \
        "https://github.com/facebook/dotslash/releases/download/v$version/dotslash-ubuntu-22.04.$arch.tar.gz"
    printf '%s  %s\n' "$checksum" "$archive/dotslash.tar.gz" | sha256sum --check
    tar -xzf "$archive/dotslash.tar.gz" -C "$archive" dotslash
    install -Dm755 "$archive/dotslash" "$HOME/.local/bin/dotslash"
)

if [[ ! -x "$HOME/.local/bin/dotslash" ]] ||
    [[ $("$HOME/.local/bin/dotslash" --version) != 'DotSlash 0.5.8' ]]; then
    install_dotslash
fi

rust_tool="rust@$(sed -n 's/^channel = "\([^"]*\)"$/\1/p' codex-rs/rust-toolchain.toml)"
pnpm_tool=$(node -p "require('./package.json').packageManager.split('+')[0]")
mise install "$rust_tool" "$pnpm_tool" just@1.51.0 aqua:nextest-rs/nextest/cargo-nextest@0.9.103

mise exec "$pnpm_tool" -- pnpm install --frozen-lockfile
(
    cd codex-rs
    mise exec "$rust_tool" -- rustup component add rust-src
    mise exec "$rust_tool" -- cargo build --locked -p codex-cli --bin codex -j 2
    "${CARGO_TARGET_DIR:-target}/debug/codex" --version
)
