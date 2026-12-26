#!/bin/sh
set -eu

REPO="Uhudsavasindankacanokcu2/unleak"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
VERSION="${VERSION:-latest}"

detect_os() {
  case "$(uname -s)" in
    Darwin) echo "darwin" ;;
    Linux) echo "linux" ;;
    *)
      echo "unleak install: unsupported OS $(uname -s)" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    arm64|aarch64) echo "arm64" ;;
    *)
      echo "unleak install: unsupported arch $(uname -m)" >&2
      exit 1
      ;;
  esac
}

verify_checksum() {
  archive="$1"
  sums="$2"
  name="$(basename "$archive")"
  expected="$(grep " ${name}\$" "$sums" | awk '{print $1}')"
  if [ -z "$expected" ]; then
    echo "unleak install: checksum entry not found for ${name}" >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$archive" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$archive" | awk '{print $1}')"
  else
    echo "unleak install: sha256sum or shasum required for verification" >&2
    exit 1
  fi
  if [ "$expected" != "$actual" ]; then
    echo "unleak install: checksum mismatch for ${name}" >&2
    exit 1
  fi
}

main() {
  os="$(detect_os)"
  arch="$(detect_arch)"

  if [ "$VERSION" = "latest" ]; then
    VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
  fi
  if [ -z "$VERSION" ]; then
    echo "unleak install: could not resolve latest release tag" >&2
    exit 1
  fi

  ver_num="${VERSION#v}"
  archive="unleak_${ver_num}_${os}_${arch}.tar.gz"
  base_url="https://github.com/${REPO}/releases/download/${VERSION}"

  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT

  echo "downloading ${archive} (${VERSION})..."
  curl -fsSL "${base_url}/${archive}" -o "${tmp}/${archive}"
  curl -fsSL "${base_url}/SHA256SUMS" -o "${tmp}/SHA256SUMS"

  verify_checksum "${tmp}/${archive}" "${tmp}/SHA256SUMS"
  tar -xzf "${tmp}/${archive}" -C "$tmp"

  if [ ! -w "$INSTALL_DIR" ]; then
    INSTALL_DIR="${HOME}/.local/bin"
    mkdir -p "$INSTALL_DIR"
  fi
  install -m 0755 "${tmp}/unleak" "${INSTALL_DIR}/unleak"
  echo "installed ${INSTALL_DIR}/unleak"
  case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *) echo "add ${INSTALL_DIR} to your PATH to run unleak" ;;
  esac
}

main "$@"
