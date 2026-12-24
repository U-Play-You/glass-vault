#!/usr/bin/env bash
set -euo pipefail

# Builds a hardened, standalone, statically OpenSSL-linked private `vault-ssh` client
# from official OpenSSH Portable (`openssh-10.6p2`) for Glass Vault.

OPENSSH_VERSION="${OPENSSH_VERSION:-10.6p2}"
OPENSSH_SHA256="${OPENSSH_SHA256:-9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b}"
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

verify_tarball_sha256() {
  local file="$1"
  local actual
  actual="$(/usr/bin/shasum -a 256 "$file" | /usr/bin/awk '{print $1}')"
  if [[ "$actual" != "$OPENSSH_SHA256" ]]; then
    echo "ERROR: SHA-256 mismatch for $file (expected $OPENSSH_SHA256, got $actual)" >&2
    return 1
  fi
}

if [[ ! -f "$TARBALL_PATH" ]]; then
  echo "==> Downloading ${OPENSSH_URL} ..."
  TMP_TARBALL="${TARBALL_PATH}.tmp.$$"
  /bin/rm -f "$TMP_TARBALL"
  /usr/bin/curl -fSL --retry 3 -o "$TMP_TARBALL" "$OPENSSH_URL"
  if ! verify_tarball_sha256 "$TMP_TARBALL"; then
    /bin/rm -f "$TMP_TARBALL"
    exit 1
  fi
  /bin/mv -f "$TMP_TARBALL" "$TARBALL_PATH"
else
  verify_tarball_sha256 "$TARBALL_PATH"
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

read -r -a LINK_TOKENS <<< "$LINK_LINE"
STATIC_LINK_ARGS=()
EXPECT_OUT=0
for tok in "${LINK_TOKENS[@]}"; do
  if [[ "$EXPECT_OUT" -eq 1 ]]; then
    if [[ "$tok" == "ssh" ]]; then
      STATIC_LINK_ARGS+=("$OUT_BIN")
    else
      STATIC_LINK_ARGS+=("$tok")
    fi
    EXPECT_OUT=0
    continue
  fi
  if [[ "$tok" == "-o" ]]; then
    STATIC_LINK_ARGS+=("-o")
    EXPECT_OUT=1
  elif [[ "$tok" == "-lcrypto" ]]; then
    STATIC_LINK_ARGS+=("$OPENSSL_DIR/lib/libcrypto.a")
  elif [[ "$tok" == "-L${OPENSSL_DIR}/lib" ]]; then
    continue
  else
    STATIC_LINK_ARGS+=("$tok")
  fi
done
printf '    %q' "${STATIC_LINK_ARGS[@]}"
printf '\n'
"${STATIC_LINK_ARGS[@]}"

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
