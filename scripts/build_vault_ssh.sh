#!/usr/bin/env bash
set -euo pipefail

# Builds a hardened, standalone, statically OpenSSL-linked private `vault-ssh` client
# from official OpenSSH Portable (`openssh-10.6p2`) for Glass Vault.

OPENSSH_VERSION="${OPENSSH_VERSION:-10.6p2}"
OPENSSH_TARBALL="openssh-${OPENSSH_VERSION}.tar.gz"
OPENSSH_URL="https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/${OPENSSH_TARBALL}"

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="$ROOT_DIR/build"
SRC_ROOT="$BUILD_DIR/openssh-src"
TARBALL_PATH="$SRC_ROOT/$OPENSSH_TARBALL"
SRC_DIR="$SRC_ROOT/openssh-${OPENSSH_VERSION}"
OUT_BIN="$BUILD_DIR/vault-ssh"
if [[ -z "${OPENSSL_DIR:-}" ]]; then
  if [[ -f "/opt/homebrew/opt/openssl/lib/libcrypto.a" ]]; then
    OPENSSL_DIR="/opt/homebrew/opt/openssl"
  elif [[ -f "/opt/homebrew/opt/openssl@3/lib/libcrypto.a" ]]; then
    OPENSSL_DIR="/opt/homebrew/opt/openssl@3"
  else
    OPENSSL_DIR="/opt/homebrew/opt/openssl"
  fi
fi

if [[ ! -d "$OPENSSL_DIR" ]]; then
  echo "ERROR: OpenSSL directory not found at $OPENSSL_DIR" >&2
  exit 1
fi
if [[ ! -f "$OPENSSL_DIR/lib/libcrypto.a" ]]; then
  echo "ERROR: Static OpenSSL archive libcrypto.a not found at $OPENSSL_DIR/lib/libcrypto.a" >&2
  exit 1
fi

/bin/mkdir -p "$SRC_ROOT"

if [[ ! -f "$TARBALL_PATH" ]]; then
  echo "==> Downloading ${OPENSSH_URL} ..."
  /usr/bin/curl -fSL --retry 3 -o "$TARBALL_PATH" "$OPENSSH_URL"
fi

if [[ ! -d "$SRC_DIR" ]]; then
  echo "==> Extracting ${OPENSSH_TARBALL} ..."
  /usr/bin/tar -xzf "$TARBALL_PATH" -C "$SRC_ROOT"
fi

cd "$SRC_DIR"

PATCH_FILE="$ROOT_DIR/scripts/vault_ssh_fd_mux.patch"
if [[ -f "$PATCH_FILE" ]] && ! /usr/bin/grep -q "gv_mux_feed_fd" mux.c; then
  echo "==> Applying Glass Vault zero-disk anonymous socketpair mux patch ..."
  /usr/bin/patch -p1 < "$PATCH_FILE"
fi

if [[ ! -f Makefile ]]; then
  echo "==> Configuring OpenSSH ${OPENSSH_VERSION} (client-only, hardened) ..."
  ./configure \
    --with-ssl-dir="$OPENSSL_DIR" \
    --without-openssl-header-check \
    --with-zlib \
    --disable-pkcs11 \
    --disable-security-key \
    --without-kerberos5 \
    --without-ldns \
    --without-libedit \
    --without-pam \
    CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -mmacosx-version-min=26.0" \
    LDFLAGS="-mmacosx-version-min=26.0"
fi

NCPU="$(/usr/sbin/sysctl -n hw.ncpu)"
echo "==> Building ssh target with ${NCPU} jobs ..."
/usr/bin/make -j"$NCPU" ssh

echo "==> Statically relinking vault-ssh against libcrypto.a (zero Homebrew dylib deps) ..."
LINK_LINE="$(/usr/bin/make -n ssh | /usr/bin/grep -E ' -o ssh([[:space:]]|$)' | /usr/bin/tail -n 1 || true)"
if [[ -z "$LINK_LINE" ]]; then
  /bin/rm -f ssh
  LINK_LINE="$(/usr/bin/make -n ssh | /usr/bin/grep -E ' -o ssh([[:space:]]|$)' | /usr/bin/tail -n 1 || true)"
fi
if [[ -z "$LINK_LINE" ]]; then
  echo "ERROR: Could not determine OpenSSH link command." >&2
  exit 1
fi

STATIC_LINK_CMD="${LINK_LINE//-lcrypto/$OPENSSL_DIR/lib/libcrypto.a}"
STATIC_LINK_CMD="${STATIC_LINK_CMD//-L$OPENSSL_DIR\/lib/}"
STATIC_LINK_CMD="${STATIC_LINK_CMD//-o ssh/-o $OUT_BIN}"
echo "    $STATIC_LINK_CMD"
eval "$STATIC_LINK_CMD"

/usr/bin/strip -x "$OUT_BIN"
/usr/bin/codesign --force --options runtime --sign "${GLASS_SIGN_IDENTITY:--}" --identifier "com.uplayyou.glassvault.vault-ssh" "$OUT_BIN"

echo "==> Verifying vault-ssh binary dependencies & signature ..."
OTOOL_OUT="$(/usr/bin/otool -L "$OUT_BIN")"
echo "$OTOOL_OUT"
if echo "$OTOOL_OUT" | /usr/bin/grep -q "/opt/homebrew/"; then
  echo "ERROR: vault-ssh still links against a Homebrew dynamic library!" >&2
  exit 1
fi
/usr/bin/codesign --verify --strict --verbose=2 "$OUT_BIN"
"$OUT_BIN" -V 2>&1
echo "==> Built standalone vault-ssh: $OUT_BIN"
