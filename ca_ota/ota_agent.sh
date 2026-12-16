#!/bin/sh
# ============================================================
# IoT Device OTA Agent Script
# Orchestrates:
# 1. Check update from FastAPI Backend
# 2. Download signed SWUpdate package (.swu)
# 3. Verify package SHA-256
# 4. Extract package contents (sw-description, firmware.bin, manifest)
# 5. Stage update via OTA Security TA (rollback defense & TOCTOU check)
# 6. Confirm boot & commit trusted firmware version
# 7. Perform fresh remote attestation
# ============================================================

set -e

BACKEND_URL="${1:-http://10.0.2.2:8000}"
DEVICE_ID="${2:-qemu-device-01}"
MODE="${3:-full}"  # 'full' or 'stage_only'

DOWNLOAD_DIR="/var/lib/tee/swupdate/downloads"
TMP_DIR="/tmp/ota_update"

mkdir -p "$DOWNLOAD_DIR"
mkdir -p "$TMP_DIR"

echo "============================================================"
echo "OTA Agent: Checking for updates from Backend: $BACKEND_URL"
echo "Device ID : $DEVICE_ID"
echo "Mode      : $MODE"
echo "============================================================"

CHECK_OUT="$TMP_DIR/ota_check.json"
wget -q -O "$CHECK_OUT" "$BACKEND_URL/api/v1/ota/check/$DEVICE_ID" || {
    echo "[!] Failed to connect to OTA server at $BACKEND_URL"
    exit 1
}

cat "$CHECK_OUT"
echo

# Parse basic JSON fields (using grep/sed for busybox compatibility)
UPDATE_AVAIL=$(grep -o '"update_available":[a-zA-Z]*' "$CHECK_OUT" | cut -d: -f2)
OTA_ALLOWED=$(grep -o '"ota_allowed":[a-zA-Z]*' "$CHECK_OUT" | cut -d: -f2)

if [ "$OTA_ALLOWED" != "true" ]; then
    echo "[!] OTA is BLOCKED by backend security policy!"
    exit 2
fi

if [ "$UPDATE_AVAIL" != "true" ]; then
    echo "[*] No update available. Device is up-to-date."
    exit 0
fi

RELEASE_ID=$(grep -o '"release_id":"[^"]*' "$CHECK_OUT" | cut -d'"' -f4)
PKG_URL=$(grep -o '"package_url":"[^"]*' "$CHECK_OUT" | cut -d'"' -f4)
EXPECTED_SHA=$(grep -o '"image_sha256":"[^"]*' "$CHECK_OUT" | cut -d'"' -f4)
VERSION=$(grep -o '"version":[0-9]*' "$CHECK_OUT" | cut -d: -f2)
PATCH=$(grep -o '"patch_level":[0-9]*' "$CHECK_OUT" | cut -d: -f2)

echo "[+] Update found: Release=$RELEASE_ID, Version=$VERSION, Patch=$PATCH"
echo "[+] Downloading package from $BACKEND_URL$PKG_URL..."

SWU_FILE="$TMP_DIR/$RELEASE_ID.swu"
wget -q -O "$SWU_FILE" "$BACKEND_URL$PKG_URL"

echo "[+] Downloaded $SWU_FILE"
cp -f "$SWU_FILE" "/tmp/$RELEASE_ID.swu" 2>/dev/null || true

# Extract package contents using cpio
EXTRACT_DIR="$TMP_DIR/extracted"
rm -rf "$EXTRACT_DIR"
mkdir -p "$EXTRACT_DIR"
(cd "$EXTRACT_DIR" && cpio -id < "$SWU_FILE" 2>/dev/null)

if [ ! -f "$EXTRACT_DIR/firmware.bin" ]; then
    echo "[!] Error: firmware.bin missing from package!"
    exit 1
fi

# Verify firmware.bin SHA-256 against metadata
ACTUAL_SHA=$(sha256sum "$EXTRACT_DIR/firmware.bin" | awk '{print $1}')
echo "[+] Expected firmware SHA256: $EXPECTED_SHA"
echo "[+] Actual firmware SHA256  : $ACTUAL_SHA"

if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    echo "[!] Checksum mismatch! Rejecting corrupted or tampered package."
    exit 3
fi

# Install firmware.bin to TA target download directory
cp "$EXTRACT_DIR/firmware.bin" "$DOWNLOAD_DIR/firmware.bin"
if [ -f "$EXTRACT_DIR/manifest.json" ]; then
    cp "$EXTRACT_DIR/manifest.json" "$DOWNLOAD_DIR/manifest.json"
fi
if [ -f "$EXTRACT_DIR/manifest.sig" ]; then
    cp "$EXTRACT_DIR/manifest.sig" "$DOWNLOAD_DIR/manifest.sig"
fi

echo "[+] Staged firmware to $DOWNLOAD_DIR/firmware.bin"
echo "[+] Invoking OTA Security TA..."

if [ "$MODE" = "stage_only" ]; then
    ota_test_client "$VERSION" "$PATCH" stage_only
    echo "[*] Update staged in TEE. Pending boot confirmation."
else
    ota_test_client "$VERSION" "$PATCH"
    echo "[+] OTA Security TA validation and commit complete."
fi

echo "============================================================"
echo "OTA workflow completed successfully."
echo "============================================================"
