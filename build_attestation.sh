#!/bin/bash
set -e

# ============================================================
# IoT Remote Attestation + Secure OTA Build Script
#
# Builds:
#   1. Attestation Trusted Application
#   2. Normal-world attestation client
#   3. OTA Security Trusted Application
#   4. OTA normal-world test client
#   5. Installs all artifacts into QEMU Buildroot overlay
#   6. Rebuilds OP-TEE/QEMU image
# ============================================================

BASE="$HOME/waseem/fyp"
ATTEST="$BASE/attestation"
OPTEE="$BASE/optee"

# ------------------------------------------------------------
# Attestation
# ------------------------------------------------------------

TA_DIR="$ATTEST/ta_attestation"
CLIENT_DIR="$ATTEST/ca_attestation"
AGENT_DIR="$ATTEST/ca_agent"
AGENT_BIN="attestation_agent"

TA_UUID="8aaaf200-2450-11e4-abe2-0002a5d5c51b"

# ------------------------------------------------------------
# OTA Security TA
# ------------------------------------------------------------

OTA_TA_DIR="$ATTEST/ota_security_ta"
OTA_TA_UUID="9f5c1a10-2450-11e4-abe2-0002a5d5c51b"

# ------------------------------------------------------------
# OTA test client
# ------------------------------------------------------------

OTA_CLIENT_DIR="$ATTEST/ca_ota"
OTA_CLIENT_BIN="ota_test_client"


# ------------------------------------------------------------
# Device KMS TA
# ------------------------------------------------------------

KMS_TA_DIR="$ATTEST/kms_ta"
KMS_TA_UUID="6b7e4c20-2450-11e4-abe2-0002a5d5c51b"

# ------------------------------------------------------------
# Device KMS normal-world test client
# ------------------------------------------------------------

KMS_CLIENT_DIR="$ATTEST/ca_kms"
KMS_CLIENT_BIN="kms_client"

# ------------------------------------------------------------
# Security Validation Test Engine
# ------------------------------------------------------------

SEC_TEST_DIR="$ATTEST/ca_security_tests"
SEC_TEST_BIN="qemu_security_test"

# ------------------------------------------------------------
# Toolchain
# ------------------------------------------------------------

TA_DEV_KIT="$OPTEE/optee_os/out/arm/export-ta_arm64"

CROSS_COMPILE="$OPTEE/toolchains/aarch64/bin/aarch64-linux-gnu-"

SYSROOT="$OPTEE/out-br/host/aarch64-buildroot-linux-gnu/sysroot"

CC="$OPTEE/out-br/host/bin/aarch64-linux-gnu-gcc"

# ------------------------------------------------------------
# QEMU Buildroot overlay
# ------------------------------------------------------------

OVERLAY="$OPTEE/build/br-ext/board/qemu/overlay"

TA_OVERLAY="$OVERLAY/lib/optee_armtz"
BIN_OVERLAY="$OVERLAY/usr/bin"

# ------------------------------------------------------------
# Attestation artifacts
# ------------------------------------------------------------

TA_SRC="$TA_DIR/ta/$TA_UUID.ta"
TA_DST="$TA_OVERLAY/$TA_UUID.ta"

CLIENT_SRC="$CLIENT_DIR/attestation_client"
CLIENT_DST="$BIN_OVERLAY/attestation_client"

AGENT_SRC="$AGENT_DIR/$AGENT_BIN"
AGENT_DST="$BIN_OVERLAY/$AGENT_BIN"

# ------------------------------------------------------------
# OTA artifacts
# ------------------------------------------------------------

OTA_TA_SRC="$OTA_TA_DIR/$OTA_TA_UUID.ta"
OTA_TA_DST="$TA_OVERLAY/$OTA_TA_UUID.ta"

OTA_CLIENT_SRC="$OTA_CLIENT_DIR/$OTA_CLIENT_BIN"
OTA_CLIENT_DST="$BIN_OVERLAY/$OTA_CLIENT_BIN"

# ------------------------------------------------------------
# KMS artifacts
# ------------------------------------------------------------

KMS_TA_SRC="$KMS_TA_DIR/6b7e4c20-2450-11e4-abe2-0002a5d5c51b.ta"
KMS_TA_DST="$TA_OVERLAY/6b7e4c20-2450-11e4-abe2-0002a5d5c51b.ta"

KMS_CLIENT_SRC="$KMS_CLIENT_DIR/$KMS_CLIENT_BIN"
KMS_CLIENT_DST="$BIN_OVERLAY/$KMS_CLIENT_BIN"

# ------------------------------------------------------------
# Security Validation artifacts
# ------------------------------------------------------------

SEC_TEST_SRC="$SEC_TEST_DIR/$SEC_TEST_BIN"
SEC_TEST_DST="$BIN_OVERLAY/$SEC_TEST_BIN"
SEC_SCRIPT_SRC="$SEC_TEST_DIR/run_security_tests.sh"
SEC_SCRIPT_DST="$BIN_OVERLAY/run_security_tests.sh"

# ------------------------------------------------------------
# Colours
# ------------------------------------------------------------

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

info()
{
    echo -e "${GREEN}[+]${NC} $1"
}

warn()
{
    echo -e "${YELLOW}[!]${NC} $1"
}

error()
{
    echo -e "${RED}[ERROR]${NC} $1"
    exit 1
}

# ============================================================
# Check prerequisites
# ============================================================

echo
info "Checking directories and toolchains..."

[ -d "$TA_DIR" ] \
    || error "Attestation TA directory not found: $TA_DIR"

[ -d "$CLIENT_DIR" ] \
    || error "Attestation client directory not found: $CLIENT_DIR"

[ -d "$AGENT_DIR" ] \
    || error "Attestation agent directory not found: $AGENT_DIR"

[ -d "$OTA_TA_DIR" ] \
    || error "OTA Security TA directory not found: $OTA_TA_DIR"

[ -d "$OTA_CLIENT_DIR" ] \
    || error "OTA client directory not found: $OTA_CLIENT_DIR"

[ -d "$KMS_TA_DIR" ] \
    || error "KMS TA directory not found: $KMS_TA_DIR"

[ -d "$KMS_CLIENT_DIR" ] \
    || error "KMS client directory not found: $KMS_CLIENT_DIR"

[ -d "$SEC_TEST_DIR" ] \
    || error "Security test directory not found: $SEC_TEST_DIR"

[ -d "$OPTEE" ] \
    || error "OP-TEE directory not found: $OPTEE"

[ -d "$TA_DEV_KIT" ] \
    || error "TA Dev Kit not found: $TA_DEV_KIT"

[ -x "${CROSS_COMPILE}gcc" ] \
    || error "AArch64 TA cross compiler not found"

[ -x "$CC" ] \
    || error "Buildroot AArch64 compiler not found"

mkdir -p "$TA_OVERLAY"
mkdir -p "$BIN_OVERLAY"

# ============================================================
# Build Attestation Trusted Application
# ============================================================

echo
info "=============================================="
info "Building Attestation Trusted Application"
info "=============================================="

cd "$TA_DIR"

make \
    CROSS_COMPILE="$CROSS_COMPILE" \
    TA_DEV_KIT_DIR="$TA_DEV_KIT"

[ -f "$TA_SRC" ] \
    || error "Attestation TA was not generated: $TA_SRC"

info "Attestation TA build successful:"
ls -lh "$TA_SRC"

# ============================================================
# Build normal-world Attestation client
# ============================================================

echo
info "=============================================="
info "Building normal-world Attestation client"
info "=============================================="

cd "$CLIENT_DIR"

rm -f attestation_client

"$CC" \
    --sysroot="$SYSROOT" \
    -I"$TA_DIR/include" \
    -I"$SYSROOT/usr/include" \
    -o attestation_client \
    attestation_client.c \
    -L"$SYSROOT/usr/lib" \
    -lteec \
    -lcrypto

[ -x "$CLIENT_SRC" ] \
    || error "Attestation client was not generated"

info "Attestation client build successful:"
ls -lh "$CLIENT_SRC"

# ============================================================
# Verify Attestation client
# ============================================================

echo
info "Checking Attestation client..."

if strings "$CLIENT_SRC" | grep -q "ROLLBACK REJECTED"; then
    info "Rollback rejection message found"
else
    warn "ROLLBACK REJECTED string not found"
fi

if strings "$CLIENT_SRC" | grep -q "DEVICE LOCKED OUT"; then
    info "Lockout message found"
else
    warn "DEVICE LOCKED OUT string not found"
fi

if strings "$CLIENT_SRC" | grep -q "patch_level"; then
    info "patch_level string found"
else
    warn "patch_level string not found"
fi

# ============================================================
# Build normal-world Continuous Attestation Agent
# ============================================================

echo
info "=============================================="
info "Building Continuous Attestation Agent"
info "=============================================="

cd "$AGENT_DIR"

rm -f "$AGENT_BIN"

"$CC" \
    --sysroot="$SYSROOT" \
    -I"$TA_DIR/include" \
    -I"$OPTEE/optee_client/libteec/include" \
    -I"$SYSROOT/usr/include" \
    -o "$AGENT_BIN" \
    attestation_agent.c \
    -L"$SYSROOT/usr/lib" \
    -L"$OPTEE/optee_client/out/libteec" \
    -lcurl \
    -lssl \
    -lcrypto \
    -lteec

[ -x "$AGENT_SRC" ] \
    || error "Attestation agent was not generated"

info "Attestation agent build successful:"
ls -lh "$AGENT_SRC"


# ============================================================
# Build OTA Security Trusted Application
# ============================================================

echo
info "=============================================="
info "Building OTA Security Trusted Application"
info "=============================================="

cd "$OTA_TA_DIR"

make \
    CROSS_COMPILE="$CROSS_COMPILE" \
    TA_DEV_KIT_DIR="$TA_DEV_KIT"

[ -f "$OTA_TA_SRC" ] \
    || error "OTA Security TA was not generated: $OTA_TA_SRC"

info "OTA Security TA build successful:"
ls -lh "$OTA_TA_SRC"

# ============================================================
# Verify OTA Security TA
# ============================================================

echo
info "Checking OTA Security TA..."

if strings "$OTA_TA_SRC" | grep -q "RBD: trusted state committed"; then
    info "Rollback commit path found"
else
    error "Rollback commit path not found in OTA Security TA"
fi

if grep -q "cmd_confirm_boot" "$OTA_TA_SRC"; then
    info "CONFIRM_BOOT path found"
else
    error "CONFIRM_BOOT path not found in OTA Security TA"
fi

if grep -q "OTA: failed to commit trusted state" "$OTA_TA_SRC"; then
    info "Trusted-state commit error path found"
else
    warn "Trusted-state commit error message not found"
fi

# ============================================================
# Build OTA normal-world test client
# ============================================================

echo
info "=============================================="
info "Building OTA test client"
info "=============================================="

cd "$OTA_CLIENT_DIR"

rm -f "$OTA_CLIENT_BIN"

"$CC" \
    --sysroot="$SYSROOT" \
    -I"$SYSROOT/usr/include" \
    -o "$OTA_CLIENT_BIN" \
    ota_test_client.c \
    -L"$SYSROOT/usr/lib" \
    -lteec \
    -lcrypto
    
[ -x "$OTA_CLIENT_SRC" ] \
    || error "OTA test client was not generated"

info "OTA test client build successful:"
ls -lh "$OTA_CLIENT_SRC"

# ============================================================
# Build Device KMS Trusted Application
# ============================================================

echo
info "=============================================="
info "Building Device KMS Trusted Application"
info "=============================================="

cd "$KMS_TA_DIR"


make \
    CROSS_COMPILE="$CROSS_COMPILE" \
    TA_DEV_KIT_DIR="$TA_DEV_KIT"

[ -f "$KMS_TA_SRC" ] \
    || error "KMS TA was not generated: $KMS_TA_SRC"

info "Device KMS TA build successful:"
ls -lh "$KMS_TA_SRC"

# ============================================================
# Build Device KMS normal-world test client
# ============================================================

echo
info "=============================================="
info "Building Device KMS test client"
info "=============================================="

cd "$KMS_CLIENT_DIR"

rm -f "$KMS_CLIENT_BIN"

"$CC" \
    --sysroot="$SYSROOT" \
    -I"$KMS_TA_DIR/include" \
    -I"$SYSROOT/usr/include" \
    -o "$KMS_CLIENT_BIN" \
    kms_client.c \
    -L"$SYSROOT/usr/lib" \
    -lteec

[ -x "$KMS_CLIENT_SRC" ] \
    || error "KMS client was not generated"

info "Device KMS client build successful:"
ls -lh "$KMS_CLIENT_SRC"

# ============================================================
# Build Security Validation Test Suite
# ============================================================

echo
info "=============================================="
info "Building Security Validation Test Engine"
info "=============================================="

make -C "$SEC_TEST_DIR" arm64

[ -x "$SEC_TEST_SRC" ] \
    || error "Security test engine was not generated: $SEC_TEST_SRC"

info "Security test engine build successful:"
ls -lh "$SEC_TEST_SRC"

# ============================================================
# Install Attestation TA
# ============================================================

echo
info "Installing Attestation TA into QEMU overlay..."

cp "$TA_SRC" "$TA_DST"

# ============================================================
# Install Attestation client
# ============================================================

echo
info "Installing Attestation client into QEMU overlay..."

cp "$CLIENT_SRC" "$CLIENT_DST"

chmod 755 "$CLIENT_DST"

# ============================================================
# Install Continuous Attestation Agent
# ============================================================

echo
info "Installing Continuous Attestation agent into QEMU overlay..."

cp "$AGENT_SRC" "$AGENT_DST"

chmod 755 "$AGENT_DST"

# ============================================================
# Install OTA Security TA
# ============================================================

echo
info "Installing OTA Security TA into QEMU overlay..."

cp "$OTA_TA_SRC" "$OTA_TA_DST"

# ============================================================
# Install OTA test client
# ============================================================

echo
info "Installing OTA test client into QEMU overlay..."

cp "$OTA_CLIENT_SRC" "$OTA_CLIENT_DST"

chmod 755 "$OTA_CLIENT_DST"

# ============================================================
# Install Device KMS TA
# ============================================================

echo
info "Installing Device KMS TA into QEMU overlay..."

cp "$KMS_TA_SRC" "$KMS_TA_DST"

# ============================================================
# Install Device KMS test client
# ============================================================

echo
info "Installing Device KMS test client into QEMU overlay..."

cp "$KMS_CLIENT_SRC" "$KMS_CLIENT_DST"

chmod 755 "$KMS_CLIENT_DST"

# ============================================================
# Install Security Validation Test Suite
# ============================================================

echo
info "Installing Security Validation Test Suite into QEMU overlay..."

cp "$SEC_TEST_SRC" "$SEC_TEST_DST"
chmod 755 "$SEC_TEST_DST"

cp "$SEC_SCRIPT_SRC" "$SEC_SCRIPT_DST"
chmod 755 "$SEC_SCRIPT_DST"

# ============================================================
# Verify installed files
# ============================================================

echo
info "=============================================="
info "Verifying QEMU overlay"
info "=============================================="

[ -f "$TA_DST" ] \
    || error "Attestation TA installation failed"

[ -x "$CLIENT_DST" ] \
    || error "Attestation client installation failed"

[ -x "$AGENT_DST" ] \
    || error "Attestation agent installation failed"

[ -f "$OTA_TA_DST" ] \
    || error "OTA Security TA installation failed"

[ -x "$OTA_CLIENT_DST" ] \
    || error "OTA test client installation failed"

[ -f "$KMS_TA_DST" ] \
    || error "Device KMS TA installation failed"

[ -x "$KMS_CLIENT_DST" ] \
    || error "Device KMS client installation failed"

[ -x "$SEC_TEST_DST" ] \
    || error "Security test engine installation failed"

[ -x "$SEC_SCRIPT_DST" ] \
    || error "Security test runner script installation failed"

echo
echo "Attestation TA:"
ls -lh "$TA_DST"

echo
echo "Attestation client:"
ls -lh "$CLIENT_DST"

echo
echo "Attestation agent:"
ls -lh "$AGENT_DST"

echo
echo "OTA Security TA:"
ls -lh "$OTA_TA_DST"

echo
echo "OTA test client:"
ls -lh "$OTA_CLIENT_DST"

echo
echo "Device KMS TA:"
ls -lh "$KMS_TA_DST"

echo
echo "Device KMS client:"
ls -lh "$KMS_CLIENT_DST"

echo
echo "Security test engine:"
ls -lh "$SEC_TEST_DST"

echo
echo "Security test runner script:"
ls -lh "$SEC_SCRIPT_DST"

# ============================================================
# Verify SHA256 hashes
# ============================================================

echo
info "=============================================="
info "Checking SHA256 hashes"
info "=============================================="

TA_SRC_HASH=$(sha256sum "$TA_SRC" | awk '{print $1}')
TA_DST_HASH=$(sha256sum "$TA_DST" | awk '{print $1}')

CLIENT_SRC_HASH=$(sha256sum "$CLIENT_SRC" | awk '{print $1}')
CLIENT_DST_HASH=$(sha256sum "$CLIENT_DST" | awk '{print $1}')

AGENT_SRC_HASH=$(sha256sum "$AGENT_SRC" | awk '{print $1}')
AGENT_DST_HASH=$(sha256sum "$AGENT_DST" | awk '{print $1}')

OTA_TA_SRC_HASH=$(sha256sum "$OTA_TA_SRC" | awk '{print $1}')
OTA_TA_DST_HASH=$(sha256sum "$OTA_TA_DST" | awk '{print $1}')

OTA_CLIENT_SRC_HASH=$(sha256sum "$OTA_CLIENT_SRC" | awk '{print $1}')
OTA_CLIENT_DST_HASH=$(sha256sum "$OTA_CLIENT_DST" | awk '{print $1}')

KMS_TA_SRC_HASH=$(sha256sum "$KMS_TA_SRC" | awk '{print $1}')
KMS_TA_DST_HASH=$(sha256sum "$KMS_TA_DST" | awk '{print $1}')

KMS_CLIENT_SRC_HASH=$(sha256sum "$KMS_CLIENT_SRC" | awk '{print $1}')
KMS_CLIENT_DST_HASH=$(sha256sum "$KMS_CLIENT_DST" | awk '{print $1}')

SEC_TEST_SRC_HASH=$(sha256sum "$SEC_TEST_SRC" | awk '{print $1}')
SEC_TEST_DST_HASH=$(sha256sum "$SEC_TEST_DST" | awk '{print $1}')

SEC_SCRIPT_SRC_HASH=$(sha256sum "$SEC_SCRIPT_SRC" | awk '{print $1}')
SEC_SCRIPT_DST_HASH=$(sha256sum "$SEC_SCRIPT_DST" | awk '{print $1}')

echo
echo "Attestation TA:"
echo "  source : $TA_SRC_HASH"
echo "  overlay: $TA_DST_HASH"

echo
echo "Attestation client:"
echo "  source : $CLIENT_SRC_HASH"
echo "  overlay: $CLIENT_DST_HASH"

echo
echo "Attestation agent:"
echo "  source : $AGENT_SRC_HASH"
echo "  overlay: $AGENT_DST_HASH"

echo
echo "OTA Security TA:"
echo "  source : $OTA_TA_SRC_HASH"
echo "  overlay: $OTA_TA_DST_HASH"

echo
echo "OTA test client:"
echo "  source : $OTA_CLIENT_SRC_HASH"
echo "  overlay: $OTA_CLIENT_DST_HASH"

echo
echo "Device KMS TA:"
echo "  source : $KMS_TA_SRC_HASH"
echo "  overlay: $KMS_TA_DST_HASH"

echo
echo "Device KMS client:"
echo "  source : $KMS_CLIENT_SRC_HASH"
echo "  overlay: $KMS_CLIENT_DST_HASH"

echo
echo "Security test engine:"
echo "  source : $SEC_TEST_SRC_HASH"
echo "  overlay: $SEC_TEST_DST_HASH"

echo
echo "Security test runner script:"
echo "  source : $SEC_SCRIPT_SRC_HASH"
echo "  overlay: $SEC_SCRIPT_DST_HASH"

[ "$TA_SRC_HASH" = "$TA_DST_HASH" ] \
    || error "Attestation TA hash mismatch"

[ "$CLIENT_SRC_HASH" = "$CLIENT_DST_HASH" ] \
    || error "Attestation client hash mismatch"

[ "$AGENT_SRC_HASH" = "$AGENT_DST_HASH" ] \
    || error "Attestation agent hash mismatch"

[ "$OTA_TA_SRC_HASH" = "$OTA_TA_DST_HASH" ] \
    || error "OTA Security TA hash mismatch"

[ "$OTA_CLIENT_SRC_HASH" = "$OTA_CLIENT_DST_HASH" ] \
    || error "OTA test client hash mismatch"

[ "$KMS_TA_SRC_HASH" = "$KMS_TA_DST_HASH" ] \
    || error "Device KMS TA hash mismatch"

[ "$KMS_CLIENT_SRC_HASH" = "$KMS_CLIENT_DST_HASH" ] \
    || error "Device KMS client hash mismatch"

[ "$SEC_TEST_SRC_HASH" = "$SEC_TEST_DST_HASH" ] \
    || error "Security test engine hash mismatch"

[ "$SEC_SCRIPT_SRC_HASH" = "$SEC_SCRIPT_DST_HASH" ] \
    || error "Security test runner script hash mismatch"

info "All artifact hashes verified"

# ============================================================
# Rebuild OP-TEE/QEMU image
# ============================================================

echo
info "=============================================="
info "Rebuilding OP-TEE/QEMU image"
info "=============================================="

cd "$OPTEE/build"

ROOTFS_GZ="$OPTEE/out-br/images/rootfs.cpio.gz"
ROOTFS_UBOOT="$OPTEE/out/bin/rootfs.cpio.uboot"

# Remove stale U-Boot ramdisk before the complete build.
rm -f "$ROOTFS_UBOOT"

info "Building complete OP-TEE/QEMU image..."

make -j"$(nproc)" TF_A_TRUSTED_BOARD_BOOT=y

# ------------------------------------------------------------
# Verify generated images
# ------------------------------------------------------------

[ -f "$ROOTFS_GZ" ] \
    || error "Buildroot rootfs not found: $ROOTFS_GZ"

[ -f "$ROOTFS_UBOOT" ] \
    || error "QEMU U-Boot rootfs not generated: $ROOTFS_UBOOT"

# ------------------------------------------------------------
# Verify S30optee in Buildroot rootfs
# ------------------------------------------------------------

info "Verifying persistent secure-storage configuration..."

ROOTFS_CHECK="$OPTEE/build/rootfs_check_S30optee"

zcat "$ROOTFS_GZ" | \
    cpio -i --to-stdout etc/init.d/S30optee 2>/dev/null \
    > "$ROOTFS_CHECK"

if grep -q "Mount persistent secure storage" "$ROOTFS_CHECK"; then
    info "Persistent secure-storage mount is present in rootfs"
else
    rm -f "$ROOTFS_CHECK"
    error "Modified S30optee was not found in Buildroot rootfs"
fi

rm -f "$ROOTFS_CHECK"

# ------------------------------------------------------------
# Final image information
# ------------------------------------------------------------

echo
info "Final QEMU image timestamps:"

ls -la \
    "$OPTEE/out-br/target/etc/init.d/S30optee" \
    "$ROOTFS_GZ" \
    "$ROOTFS_UBOOT"
# ============================================================
# Finished
# ============================================================

echo
echo "============================================================"
info "BUILD COMPLETE"
echo "============================================================"

echo
echo "Installed Trusted Applications:"
echo "  Attestation:"
echo "    $TA_DST"
echo
echo "  OTA Security:"
echo "    $OTA_TA_DST"

echo
echo "Installed normal-world clients:"
echo "  Attestation client:"
echo "    $CLIENT_DST"
echo
echo "  Attestation agent:"
echo "    $AGENT_DST"
echo
echo "  OTA:"
echo "    $OTA_CLIENT_DST"

echo
echo "To start QEMU:"
echo
echo "  cd $OPTEE/build"
echo "  cd ~/waseem/fyp/optee/build"
echo "  make TF_A_TRUSTED_BOARD_BOOT=y QEMU_PSS_AUTOMOUNT=y run-only"

echo
echo "OTA test commands inside QEMU:"
echo
echo "  ota_test_client 2 2"
echo "  ota_test_client 1 1"
echo

echo
echo "  Device KMS:"
echo "    $KMS_TA_DST"
echo
echo "  KMS:"
echo "    $KMS_CLIENT_DST"

echo
echo "KMS test command inside QEMU:"
echo
echo "  kms_client"
echo
echo "Security validation commands inside QEMU (Test Cases T-01 to T-12):"
echo
echo "  run_security_tests.sh"
echo "  run_security_tests.sh T-01"
echo "  qemu_security_test"