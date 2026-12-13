#!/usr/bin/env bash
set -euo pipefail

# Prepare a reproducible Linux build toolchain without changing system Node installations.
node_version=26.15.0
corepack_version=0.37.0
toolchain_dir="$HOME/.local/dsh-build"
node_dir="$toolchain_dir/node"
corepack_dir="$toolchain_dir/corepack"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"

if [[ "$(uname -s)" != Linux ]]; then
  echo 'This setup script requires Linux.' >&2
  exit 1
fi

case "$(uname -m)" in
  x86_64) node_arch=x64 ;;
  aarch64) node_arch=arm64 ;;
  *) echo 'This setup script supports Linux x86_64 and aarch64.' >&2; exit 1 ;;
esac

if ! getconf GNU_LIBC_VERSION >/dev/null 2>&1; then
  echo 'The official Node.js binary used here requires a glibc Linux distribution.' >&2
  exit 1
fi
glibc_version="$(getconf GNU_LIBC_VERSION)"
glibc_version="${glibc_version##* }"
kernel_version="$(uname -r)"
if [[ ! "$glibc_version" =~ ^([0-9]+)\.([0-9]+)$ ]] ||
   (( 10#${BASH_REMATCH[1]} < 2 || (10#${BASH_REMATCH[1]} == 2 && 10#${BASH_REMATCH[2]} < 34) )); then
  echo 'Node.js 26 requires glibc 2.34 or newer.' >&2
  exit 1
fi
if [[ ! "$kernel_version" =~ ^([0-9]+)\.([0-9]+)\. ]] ||
   (( 10#${BASH_REMATCH[1]} < 5 || (10#${BASH_REMATCH[1]} == 5 && 10#${BASH_REMATCH[2]} < 14) )); then
  echo 'Node.js 26 requires Linux kernel 5.14 or newer.' >&2
  exit 1
fi

required_commands=(curl tar xz sha256sum git python3 make cc c++)
missing_commands=()
for command_name in "${required_commands[@]}"; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    missing_commands+=("$command_name")
  fi
done

if (( ${#missing_commands[@]} > 0 )); then
  if (( EUID == 0 )); then
    privilege=()
  elif command -v sudo >/dev/null 2>&1; then
    privilege=(sudo)
  else
    echo "Missing commands: ${missing_commands[*]}. Install build tools as root, then rerun." >&2
    exit 1
  fi

  if command -v apt-get >/dev/null 2>&1; then
    "${privilege[@]}" apt-get update
    "${privilege[@]}" apt-get install -y ca-certificates curl xz-utils tar coreutils git python3 make gcc g++ libatomic1
  elif command -v dnf >/dev/null 2>&1; then
    "${privilege[@]}" dnf install -y ca-certificates curl xz tar coreutils git python3 make gcc gcc-c++ libatomic
  else
    echo "Missing commands: ${missing_commands[*]}. Install them with this distribution's package manager, then rerun." >&2
    exit 1
  fi
fi

mkdir -p "$toolchain_dir"
if [[ ! -e "$node_dir/bin/node" ]]; then
  temporary_dir="$(mktemp -d "$toolchain_dir/.node-install.XXXXXX")"
  trap 'rm -rf "$temporary_dir"' EXIT
  archive="node-v${node_version}-linux-${node_arch}.tar.xz"
  release_url="https://nodejs.org/dist/v${node_version}"
  curl --fail --location --retry 3 --retry-delay 2 --output "$temporary_dir/$archive" "$release_url/$archive"
  curl --fail --location --retry 3 --retry-delay 2 --output "$temporary_dir/SHASUMS256.txt" "$release_url/SHASUMS256.txt"
  expected_sha="$(awk -v archive="$archive" '$2 == archive { print $1 }' "$temporary_dir/SHASUMS256.txt")"
  if [[ ! "$expected_sha" =~ ^[[:xdigit:]]{64}$ ]]; then
    echo "No unique SHA-256 entry for $archive in Node.js SHASUMS256.txt." >&2
    exit 1
  fi
  actual_sha="$(sha256sum "$temporary_dir/$archive")"
  actual_sha="${actual_sha%% *}"
  if [[ "$actual_sha" != "$expected_sha" ]]; then
    echo "SHA-256 mismatch for $archive." >&2
    exit 1
  fi
  tar -xJf "$temporary_dir/$archive" -C "$temporary_dir"
  mv "$temporary_dir/node-v${node_version}-linux-${node_arch}" "$node_dir"
fi

if ! installed_node_version="$("$node_dir/bin/node" --version)"; then
  echo 'Node.js could not start; install the libatomic runtime (libatomic1 on Debian/Ubuntu, libatomic on Fedora/RHEL).' >&2
  exit 1
fi
if [[ "$installed_node_version" != "v$node_version" ]]; then
  echo "Expected Node.js v$node_version at $node_dir; remove that directory to reinstall." >&2
  exit 1
fi

export PATH="$node_dir/bin:$PATH"
if [[ ! -x "$corepack_dir/bin/corepack" ]] || [[ "$("$corepack_dir/bin/corepack" --version)" != "$corepack_version" ]]; then
  npm install --global --prefix "$corepack_dir" "corepack@$corepack_version"
fi
export PATH="$corepack_dir/bin:$PATH"
corepack enable pnpm --install-directory "$corepack_dir/bin"

cat > "$toolchain_dir/env.sh" <<'EOF'
export PATH="$HOME/.local/dsh-build/corepack/bin:$HOME/.local/dsh-build/node/bin:$PATH"
EOF

cd "$repo_root"
echo "Node.js: $(node --version)"
echo "Corepack: $(corepack --version)"
echo "pnpm: $(pnpm --version)"
pnpm install --frozen-lockfile
pnpm run build

echo "Build complete. In a new shell, run: source \"$toolchain_dir/env.sh\""
