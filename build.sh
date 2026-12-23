#!/usr/bin/env bash
set -euo pipefail

# Usage:
#   ./build.sh                 -> Build "build/Glass Vault.app" (ad-hoc + Hardened Runtime, incremental)
#   ./build.sh --debug         -> Debug build (-Onone -g -DDEBUG, allows local lldb attachment)
#   ./build.sh --test [args]   -> Build & run build/GlassVaultTests (supports --filter <suite>, --list, --file-tests)
#   ./build.sh --build-tests   -> Compile build/GlassVaultTests only
#   ./build.sh --install       -> Build + atomic RENAME_SWAP install to "/Applications/Glass Vault.app"
#   ./build.sh --clean         -> Clean incremental build cache before building
#   GLASS_SIGN_IDENTITY="Developer ID Application: ..." ./build.sh --release
#                              -> Release build with Developer ID + Hardened Runtime + Timestamp (M-12)

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$ROOT_DIR/build"
APP_NAME="GlassVault"
APP_BUNDLE_NAME="Glass Vault"
BUNDLE_ID="com.uplayyou.glassvault"
APP_BUNDLE="$BUILD_DIR/${APP_BUNDLE_NAME}.app"
SDKROOT="$(/usr/bin/xcrun --sdk macosx --show-sdk-path)"
ARCH="$(/usr/bin/uname -m)"
TARGET="${ARCH}-apple-macos26.0"
NCPU="$(/usr/sbin/sysctl -n hw.ncpu 2>/dev/null || echo 4)"

DO_TEST=0
BUILD_TESTS_ONLY=0
DO_INSTALL=0
RELEASE_MODE=0
DEBUG_MODE=0
BUILD_SSH_ONLY=0
DO_CLEAN=0
TEST_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --test) DO_TEST=1; shift ;;
    --build-tests) BUILD_TESTS_ONLY=1; shift ;;
    --build-ssh) BUILD_SSH_ONLY=1; shift ;;
    --install) DO_INSTALL=1; shift ;;
    --release) RELEASE_MODE=1; shift ;;
    --debug) DEBUG_MODE=1; shift ;;
    --clean) DO_CLEAN=1; shift ;;
    --filter)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --filter requires a suite name argument." >&2
        exit 2
      fi
      TEST_ARGS+=("--filter" "$2")
      shift 2
      ;;
    --filter=*|--list|--file-tests)
      TEST_ARGS+=("$1")
      shift
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ "$BUILD_SSH_ONLY" -eq 1 ]]; then
  exec "$ROOT_DIR/scripts/build_vault_ssh.sh"
fi

if [[ "$DO_CLEAN" -eq 1 ]]; then
  /bin/rm -rf "$BUILD_DIR/obj" "$BUILD_DIR/ModuleCache"
fi

SWIFT_OPT_FLAGS=("-O")
BUILD_MODE="opt"
if [[ "$DEBUG_MODE" -eq 1 ]]; then
  if [[ "$RELEASE_MODE" -eq 1 ]]; then
    echo "ERROR: --debug cannot be combined with --release." >&2
    exit 2
  fi
  SWIFT_OPT_FLAGS=("-Onone" "-g" "-DDEBUG")
  BUILD_MODE="debug"
elif [[ "$RELEASE_MODE" -eq 1 ]]; then
  SWIFT_OPT_FLAGS=("-O" "-whole-module-optimization")
  BUILD_MODE="release"
fi

/bin/mkdir -p "$BUILD_DIR/ModuleCache" "$BUILD_DIR/tmp" "$BUILD_DIR/obj"
export TMPDIR="$BUILD_DIR/tmp"

CORE_SOURCES=(
  "$ROOT_DIR/Core/SecureMemory.swift"
  "$ROOT_DIR/Core/VaultPaths.swift"
  "$ROOT_DIR/Core/FileSecurity.swift"
  "$ROOT_DIR/Core/SocketIO.swift"
  "$ROOT_DIR/Core/ProcessInspector.swift"
  "$ROOT_DIR/Core/MagpieRedactor.swift"
  "$ROOT_DIR/Core/AuditLogCipher.swift"
  "$ROOT_DIR/Core/AuditLogStore.swift"
  "$ROOT_DIR/Crypto/Bech32AndBase64.swift"
  "$ROOT_DIR/Crypto/VLTContainerEngine.swift"
  "$ROOT_DIR/Core/HarnessAccessPolicyStore.swift"
  "$ROOT_DIR/Crypto/SSHWireCodec.swift"
  "$ROOT_DIR/Crypto/VaultKeyStore.swift"
  "$ROOT_DIR/Auth/AuthHelperIPC.swift"
  "$ROOT_DIR/Auth/BiometricEvaluator.swift"
  "$ROOT_DIR/Auth/AuthLeaseManager.swift"
  "$ROOT_DIR/Agent/SSHTargetResolver.swift"
  "$ROOT_DIR/Agent/UnifiedSSHAgent.swift"
  "$ROOT_DIR/Agent/SSHTunnelManager.swift"
  "$ROOT_DIR/Agent/WarmCLISandboxManager.swift"
  "$ROOT_DIR/Agent/ProxyCredentialInjector.swift"
  "$ROOT_DIR/Agent/ProxyProtocolEngines.swift"
  "$ROOT_DIR/Agent/ManagedBrewStore.swift"
  "$ROOT_DIR/Agent/Broker/VLTPolicy.swift"
  "$ROOT_DIR/Agent/Broker/VLTVaultResolver.swift"
  "$ROOT_DIR/Agent/Broker/TLSConnectGateway.swift"
  "$ROOT_DIR/Agent/Broker/HiddenRAMDisk.swift"
  "$ROOT_DIR/Agent/Broker/SeatbeltRunner.swift"
  "$ROOT_DIR/Agent/Broker/SandboxRecorder.swift"
  "$ROOT_DIR/Agent/VaultAccountService.swift"
  "$ROOT_DIR/Agent/CLIVaultProtocol.swift"
  "$ROOT_DIR/Agent/CLIVaultServer.swift"
  "$ROOT_DIR/Agent/CLIVaultClient.swift"
)

UI_SOURCES=(
  "$ROOT_DIR/UI/ApprovalCardView.swift"
  "$ROOT_DIR/UI/LiquidGlassHUD.swift"
  "$ROOT_DIR/UI/FloatingBypassPill.swift"
  "$ROOT_DIR/UI/AuditHistoryView.swift"
  "$ROOT_DIR/UI/NativeNotifications.swift"
  "$ROOT_DIR/UI/CreateKeySheet.swift"
  "$ROOT_DIR/UI/EncryptSecretSheet.swift"
  "$ROOT_DIR/UI/ManagedBrewStoreView.swift"
  "$ROOT_DIR/UI/MainWindowView.swift"
  "$ROOT_DIR/UI/MainWindowHost.swift"
  "$ROOT_DIR/UI/SSHKeyDetailView.swift"
  "$ROOT_DIR/UI/CLISecretDetailView.swift"
  "$ROOT_DIR/App/GlassVaultApp.swift"
  "$ROOT_DIR/App/GlassVaultCLI.swift"
)

TEST_SOURCES=(
  "$ROOT_DIR/Tests/TestHarness.swift"
  "$ROOT_DIR/Tests/CoreAndBrokerTests.swift"
  "$ROOT_DIR/Tests/ServiceAndAuthTests.swift"
  "$ROOT_DIR/Tests/CryptoAndSSHTests.swift"
  "$ROOT_DIR/Tests/ServerAndRegressionTests.swift"
  "$ROOT_DIR/Tests/Round2RegressionTests.swift"
)

verify_ui_architecture_boundaries() {
  local violations
  violations="$(/usr/bin/python3 - "$ROOT_DIR/UI" <<'PY'
import os, re, sys
ui_dir = sys.argv[1]
forbidden = re.compile(r'\b(VLTContainerEngine|VLTContainerEngine|GVLTACLEngine|FileSecurity)\.|(?<![A-Za-z0-9_])(unlinkat|evaluatePolicy)\s*\(')
hits = []
for name in sorted(os.listdir(ui_dir)):
    if not name.endswith(".swift"):
        continue
    path = os.path.join(ui_dir, name)
    with open(path, "r", encoding="utf-8") as f:
        for idx, line in enumerate(f, 1):
            code = line.split("//", 1)[0]
            if forbidden.search(code):
                hits.append(f"UI/{name}:{idx}: {line.strip()}")
if hits:
    print("\n".join(hits))
PY
)"
  if [[ -n "$violations" ]]; then
    echo "ERROR: UI layer architecture boundary violation detected (delegate to VaultAccountService / SSHKeyService / BiometricEvaluator):" >&2
    echo "$violations" >&2
    exit 1
  fi
}

verify_ui_architecture_boundaries

generate_output_file_map() {
  local cache_dir="$1"
  local map_file="$2"
  shift 2
  /bin/mkdir -p "$cache_dir"
  /usr/bin/python3 - "$cache_dir" "$map_file" "$@" <<'PY'
import hashlib, json, os, sys
cache_dir, map_file = sys.argv[1], sys.argv[2]
sources = sys.argv[3:]
mapping = {
    "": {
        "swift-dependencies": os.path.join(cache_dir, "master.swiftdeps"),
        "swiftmodule": os.path.join(cache_dir, "module.swiftmodule"),
    }
}
for src in sources:
    tag = hashlib.sha256(src.encode()).hexdigest()[:10]
    base = os.path.splitext(os.path.basename(src))[0] + "_" + tag
    mapping[src] = {
        "object": os.path.join(cache_dir, base + ".o"),
        "swiftmodule": os.path.join(cache_dir, base + ".swiftmodule"),
        "swift-dependencies": os.path.join(cache_dir, base + ".swiftdeps"),
    }
with open(map_file, "w", encoding="utf-8") as f:
    json.dump(mapping, f)
PY
}

compile_swift_target() {
  local module_name="$1"
  local output_bin="$2"
  shift 2

  local sources=()
  local frameworks=()
  local libs=()
  local mode="sources"
  for item in "$@"; do
    if [[ "$item" == "--frameworks" ]]; then
      mode="frameworks"
      continue
    elif [[ "$item" == "--libs" ]]; then
      mode="libs"
      continue
    fi
    if [[ "$mode" == "sources" ]]; then
      sources+=("$item")
    elif [[ "$mode" == "frameworks" ]]; then
      frameworks+=("-framework" "$item")
    else
      libs+=("-l${item}")
    fi
  done

  if [[ "$RELEASE_MODE" -eq 1 ]]; then
    /usr/bin/swiftc \
      -parse-as-library \
      -target "$TARGET" \
      -sdk "$SDKROOT" \
      -module-cache-path "$BUILD_DIR/ModuleCache" \
      -module-name "$module_name" \
      -j "$NCPU" \
      "${SWIFT_OPT_FLAGS[@]}" \
      "${sources[@]}" \
      "${frameworks[@]}" \
      ${libs[@]+"${libs[@]}"} \
      -o "$output_bin"
  else
    local cache_dir="$BUILD_DIR/obj/${module_name}-${BUILD_MODE}"
    local map_file="$cache_dir/output-file-map.json"
    local cached_bin="$cache_dir/${module_name}"
    if [[ ! -x "$cached_bin" ]]; then
      /bin/rm -f "$cache_dir/master.swiftdeps" "$cache_dir/master.priors"
    fi
    generate_output_file_map "$cache_dir" "$map_file" "${sources[@]}"
    /usr/bin/swiftc \
      -parse-as-library \
      -emit-executable \
      -incremental \
      -output-file-map "$map_file" \
      -emit-module-path "$cache_dir/module.swiftmodule" \
      -target "$TARGET" \
      -sdk "$SDKROOT" \
      -module-cache-path "$BUILD_DIR/ModuleCache" \
      -module-name "$module_name" \
      -j "$NCPU" \
      "${SWIFT_OPT_FLAGS[@]}" \
      "${sources[@]}" \
      "${frameworks[@]}" \
      ${libs[@]+"${libs[@]}"} \
      -o "$cached_bin"
    if [[ ! -x "$cached_bin" ]]; then
      echo "ERROR: expected compiled binary missing: $cached_bin" >&2
      exit 1
    fi
    /bin/cp "$cached_bin" "$output_bin"
    /bin/chmod 0755 "$output_bin"
  fi
  if [[ ! -x "$output_bin" ]]; then
    echo "ERROR: expected output binary missing: $output_bin" >&2
    exit 1
  fi
}

if [[ "$DO_TEST" -eq 1 || "$BUILD_TESTS_ONLY" -eq 1 ]]; then
  echo "==> Compiling ${APP_NAME}Tests ($TARGET, mode=$BUILD_MODE, jobs=$NCPU)..."
  compile_swift_target "${APP_NAME}Tests" "$BUILD_DIR/${APP_NAME}Tests" \
    "${CORE_SOURCES[@]}" \
    "${TEST_SOURCES[@]}" \
    --frameworks AppKit Foundation Security CryptoKit Network ServiceManagement Carbon LocalAuthentication \
    --libs sqlite3
  /usr/bin/codesign --force --sign "-" --identifier "${BUNDLE_ID}.tests" "$BUILD_DIR/${APP_NAME}Tests"
  echo "==> Test binary built: $BUILD_DIR/${APP_NAME}Tests"
  if [[ "$DO_TEST" -eq 1 ]]; then
    echo "==> Running ${APP_NAME}Tests ${TEST_ARGS[*]:-}..."
    "$BUILD_DIR/${APP_NAME}Tests" "${TEST_ARGS[@]}"
  fi
  exit 0
fi

echo "==> SDK: $SDKROOT"
echo "==> Target: $TARGET (mode=$BUILD_MODE, jobs=$NCPU)"

/bin/rm -rf "$APP_BUNDLE"
/bin/mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"
/bin/cp "$ROOT_DIR/Resources/Info.plist" "$APP_BUNDLE/Contents/Info.plist"
if [[ -n "${GLASS_BUNDLE_VERSION:-}" ]]; then
  /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString ${GLASS_BUNDLE_VERSION}" "$APP_BUNDLE/Contents/Info.plist"
fi
if [[ -n "${GLASS_BUILD_NUMBER:-}" ]]; then
  /usr/libexec/PlistBuddy -c "Set :CFBundleVersion ${GLASS_BUILD_NUMBER}" "$APP_BUNDLE/Contents/Info.plist"
fi
if [[ -f "$ROOT_DIR/Resources/AppIcon.icns" ]]; then
  /bin/cp "$ROOT_DIR/Resources/AppIcon.icns" "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
fi

if [[ ! -x "$BUILD_DIR/vault-ssh" ]]; then
  "$ROOT_DIR/scripts/build_vault_ssh.sh"
fi
/bin/mkdir -p "$APP_BUNDLE/Contents/Helpers"
/bin/cp "$BUILD_DIR/vault-ssh" "$APP_BUNDLE/Contents/Helpers/vault-ssh"
/bin/chmod 0755 "$APP_BUNDLE/Contents/Helpers/vault-ssh"

HELPER_BUNDLE="$APP_BUNDLE/Contents/Helpers/GlassVaultAuthHelper.app"
/bin/mkdir -p "$HELPER_BUNDLE/Contents/MacOS" "$HELPER_BUNDLE/Contents/Resources"
/bin/cp "$ROOT_DIR/Resources/AuthHelperInfo.plist" "$HELPER_BUNDLE/Contents/Info.plist"
if [[ -f "$ROOT_DIR/Resources/AppIcon.icns" ]]; then
  /bin/cp "$ROOT_DIR/Resources/AppIcon.icns" "$HELPER_BUNDLE/Contents/Resources/AppIcon.icns"
fi
echo "==> Compiling GlassVaultAuthHelper..."
compile_swift_target "GlassVaultAuthHelper" "$HELPER_BUNDLE/Contents/MacOS/GlassVaultAuthHelper" \
  "$ROOT_DIR/Auth/AuthHelperIPC.swift" \
  "$ROOT_DIR/UI/ApprovalCardView.swift" \
  "$ROOT_DIR/Helper/AuthHelperMain.swift" \
  --frameworks SwiftUI AppKit Foundation Security CryptoKit QuartzCore LocalAuthentication LocalAuthenticationEmbeddedUI

echo "==> Compiling ${APP_NAME}..."
compile_swift_target "$APP_NAME" "$APP_BUNDLE/Contents/MacOS/${APP_NAME}" \
  "${CORE_SOURCES[@]}" \
  "${UI_SOURCES[@]}" \
  --frameworks SwiftUI AppKit Foundation Security CryptoKit Network ServiceManagement Carbon LocalAuthentication LocalAuthenticationEmbeddedUI UserNotifications \
  --libs sqlite3

SIGN_IDENTITY="${GLASS_SIGN_IDENTITY:-}"
if [[ "$RELEASE_MODE" -eq 1 ]]; then
  if [[ -z "$SIGN_IDENTITY" || "$SIGN_IDENTITY" == "-" ]]; then
    echo "ERROR: --release requires GLASS_SIGN_IDENTITY ('Developer ID Application: ...')." >&2
    exit 1
  fi
  /usr/bin/codesign --force --options runtime --timestamp \
    --sign "$SIGN_IDENTITY" \
    --identifier "${BUNDLE_ID}.vault-ssh" \
    "$APP_BUNDLE/Contents/Helpers/vault-ssh"
  /usr/bin/codesign --force --options runtime --timestamp \
    --sign "$SIGN_IDENTITY" \
    --identifier "${BUNDLE_ID}.auth-helper" \
    "$HELPER_BUNDLE"
  /usr/bin/codesign --force --options runtime --timestamp \
    --sign "$SIGN_IDENTITY" \
    --identifier "$BUNDLE_ID" \
    "$APP_BUNDLE"
else
  if [[ -z "$SIGN_IDENTITY" ]]; then
    SIGN_IDENTITY="-"
  fi
  /usr/bin/codesign --force --options runtime --sign "$SIGN_IDENTITY" --identifier "${BUNDLE_ID}.vault-ssh" "$APP_BUNDLE/Contents/Helpers/vault-ssh"
  /usr/bin/codesign --force --options runtime --sign "$SIGN_IDENTITY" --identifier "${BUNDLE_ID}.auth-helper" "$HELPER_BUNDLE"
  /usr/bin/codesign --force --options runtime --sign "$SIGN_IDENTITY" --identifier "$BUNDLE_ID" "$APP_BUNDLE"
fi

/usr/bin/codesign --verify --deep --strict --verbose=2 "$APP_BUNDLE"
SIGN_CHECK="$(/usr/bin/codesign -dvv "$APP_BUNDLE" 2>&1)"
HELPER_SIGN_CHECK="$(/usr/bin/codesign -dvv "$HELPER_BUNDLE" 2>&1)"
/usr/bin/grep -q "CodeDirectory.*runtime" <<< "$SIGN_CHECK" || {
  echo "ERROR: signature missing Hardened Runtime (--options runtime) flag." >&2
  exit 1
}
/usr/bin/grep -q "CodeDirectory.*runtime" <<< "$HELPER_SIGN_CHECK" || {
  echo "ERROR: auth helper signature missing Hardened Runtime (--options runtime) flag." >&2
  exit 1
}
if [[ "$RELEASE_MODE" -eq 1 ]]; then
  SIGN_INFO="$SIGN_CHECK"
  /usr/bin/grep -q "Authority=Developer ID Application:" <<< "$SIGN_INFO" || {
    echo "ERROR: --release signature is not a Developer ID Application certificate." >&2
    exit 1
  }
  /usr/bin/grep -q "CodeDirectory.*runtime" <<< "$SIGN_INFO" || {
    echo "ERROR: --release signature missing Hardened Runtime flag." >&2
    exit 1
  }
  echo "$SIGN_INFO" | /usr/bin/grep -q "Timestamp=" || {
    echo "ERROR: --release signature missing trusted Timestamp." >&2
    exit 1
  }
  if [[ -n "${GLASS_TEAM_ID:-}" ]]; then
    echo "$SIGN_INFO" | /usr/bin/grep -q "TeamIdentifier=${GLASS_TEAM_ID}$" || {
      echo "ERROR: --release TeamIdentifier does not match GLASS_TEAM_ID=${GLASS_TEAM_ID}." >&2
      exit 1
    }
  fi
fi
echo "==> Build succeeded: $APP_BUNDLE"

if [[ "$DO_INSTALL" -eq 1 ]]; then
  INSTALL_APP="/Applications/${APP_BUNDLE_NAME}.app"
  STAGING_APP="/Applications/.${APP_NAME}.staging.app"
  echo "==> Installing atomically (RENAME_SWAP) to $INSTALL_APP ..."
  /bin/rm -rf "$STAGING_APP"
  /bin/cp -R "$APP_BUNDLE" "$STAGING_APP"
  /usr/bin/codesign --verify --deep --strict "$STAGING_APP"
  if [[ -d "$INSTALL_APP" ]]; then
    "$APP_BUNDLE/Contents/MacOS/${APP_NAME}" install-bundle "$STAGING_APP" "$INSTALL_APP"
    /bin/rm -rf "$STAGING_APP"
  else
    /bin/mv "$STAGING_APP" "$INSTALL_APP"
  fi
  echo "==> Installed: $INSTALL_APP"
fi
