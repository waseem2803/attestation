#!/bin/sh
# ==============================================================================
# run_security_tests.sh
# 
# On-Device Security Validation Test Runner for QEMU ARM64 / OP-TEE Environment.
# Executes the complete suite of 12 Security Test Cases (T-01 to T-12)
# from inside QEMU against the FastAPI Attestation Backend.
#
# Target: QEMU ARM64 Linux guest (Buildroot / BusyBox /bin/sh)
#
# Test Suite Coverage:
#   T-01: Valid Attestation           (Enrolled PKA, Depth 1, τ = 300s)
#   T-02: Signature Tampering         (Corrupted signature, COMPROMISED, τ = 10s)
#   T-03: Evidence Digest Mutation    (Tampered digest, COMPROMISED, τ = 10s)
#   T-04: Foreign Key Signing         (Unauthorized Key B, COMPROMISED, τ = 10s)
#   T-05: Nonce Replay                (Consumed nonce reuse, UNTRUSTED, τ = 10s)
#   T-06: Expired Nonce               (Unissued/stale challenge, UNTRUSTED, τ = 10s)
#   T-07: Unregistered Device         (Unknown ID rejection, HTTP 400)
#   T-08: Firmware Rollback           (SVN downgrade rejection, FAILED_POLICY, τ = 10s)
#   T-09: Runtime Binary Modification (IMA digest mismatch, FAILED_POLICY, τ = 10s)
#   T-10: TOCTOU Race                 (Process race flag set, FAILED_POLICY, τ = 10s)
#   T-11: Adaptive Depth Escalation   (Policy trigger escalates Depth 1 → 3, τ = 10s)
#   T-12: Markov Frequency Throttle   (High-risk transition accelerates to τ = 10s)
# ==============================================================================

set -e

# Default backend address from inside QEMU (10.0.2.2 is host loopback in SLIRP)
BACKEND_URL="http://10.0.2.2:8000"
TEST_TARGET="all"
VERBOSE=0

# Parse arguments
while [ $# -gt 0 ]; do
    case "$1" in
        --backend|-b)
            BACKEND_URL="$2"
            shift 2
            ;;
        --test|-t)
            TEST_TARGET="$2"
            shift 2
            ;;
        -v|--verbose)
            VERBOSE=1
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [OPTIONS] [TEST_ID]"
            echo ""
            echo "Options:"
            echo "  --backend, -b <url>   Backend URL (default: http://10.0.2.2:8000)"
            echo "  --test, -t <ID>       Test ID to run (T-01 .. T-12, or 'all')"
            echo "  --verbose, -v         Enable verbose execution tracing"
            echo "  --help, -h            Show this help message"
            echo ""
            echo "Examples:"
            echo "  $0                  # Run all 12 tests inside QEMU"
            echo "  $0 T-01             # Run only Test Case T-01"
            echo "  $0 --backend http://192.168.1.100:8000"
            exit 0
            ;;
        T-*)
            TEST_TARGET="$1"
            shift
            ;;
        all)
            TEST_TARGET="all"
            shift
            ;;
        *)
            echo "Unknown option: $1"
            echo "Use --help for usage information"
            exit 1
            ;;
    esac
done

# Colors (ANSI escape codes)
CLR_RESET="\033[0m"
CLR_BOLD="\033[1m"
CLR_GREEN="\033[1;32m"
CLR_YELLOW="\033[1;33m"
CLR_RED="\033[1;31m"
CLR_CYAN="\033[1;36m"
CLR_BLUE="\033[1;34m"

echo "${CLR_BLUE}========================================================================================${CLR_RESET}"
echo "${CLR_BOLD}  IoT Remote Attestation: Security Validation Test Suite (Inside QEMU ARM64)  ${CLR_RESET}"
echo "${CLR_BLUE}========================================================================================${CLR_RESET}"
echo "  Target Host / Kernel  : $(uname -m) Linux $(uname -r)"
echo "  Connected Backend     : ${CLR_GREEN}${BACKEND_URL}${CLR_RESET}"
echo "  Target Scope          : ${CLR_CYAN}${TEST_TARGET}${CLR_RESET}"
echo "${CLR_BLUE}========================================================================================${CLR_RESET}"
echo ""

# Locate the compiled test engine binary
BINARY=""
for candidate in \
    "/usr/bin/qemu_security_test" \
    "./qemu_security_test" \
    "/mnt/host/qemu_security_test" \
    "/mnt/host/attestation/ca_security_tests/qemu_security_test" \
    "$(dirname "$0")/qemu_security_test"; do
    if [ -x "$candidate" ]; then
        BINARY="$candidate"
        break
    fi
done

if [ -z "$BINARY" ]; then
    echo "${CLR_RED}[ERROR] qemu_security_test binary not found!${CLR_RESET}"
    echo "Checked locations:"
    echo "  - /usr/bin/qemu_security_test"
    echo "  - ./qemu_security_test"
    echo "  - /mnt/host/attestation/ca_security_tests/qemu_security_test"
    echo ""
    echo "Please build the binary on the host with:"
    echo "  make -C ~/waseem/fyp/attestation/ca_security_tests install"
    exit 1
fi

# Check backend connectivity from inside QEMU
echo "[*] Checking connectivity to Backend (${BACKEND_URL})..."
HEALTH_OK=0
if wget -q -O /dev/null --spider "${BACKEND_URL}/api/v1/health" 2>/dev/null; then
    HEALTH_OK=1
elif wget -q -O /dev/null "${BACKEND_URL}/api/v1/health" 2>/dev/null; then
    HEALTH_OK=1
fi

if [ $HEALTH_OK -eq 0 ]; then
    # In case /health returns 404 but root or docs respond
    if wget -q -O /dev/null "${BACKEND_URL}/docs" 2>/dev/null || wget -q -O /dev/null "${BACKEND_URL}/" 2>/dev/null; then
        HEALTH_OK=1
    fi
fi

if [ $HEALTH_OK -eq 1 ]; then
    echo "    ${CLR_GREEN}[+] Backend connection verified (Online)${CLR_RESET}"
else
    echo "    ${CLR_YELLOW}[!] Warning: Backend at ${BACKEND_URL} did not respond to ping.${CLR_RESET}"
    echo "    ${CLR_YELLOW}    Ensure uvicorn is running on the host machine:${CLR_RESET}"
    echo "    ${CLR_CYAN}    cd ~/waseem/fyp/attestation-backend && .venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000${CLR_RESET}"
    echo ""
    echo "    Proceeding with test execution attempt..."
fi

# Execute the test engine binary
ARGS="--backend ${BACKEND_URL} --test ${TEST_TARGET}"
if [ $VERBOSE -eq 1 ]; then
    ARGS="${ARGS} --verbose"
fi

exec "$BINARY" $ARGS
