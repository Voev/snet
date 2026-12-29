#!/usr/bin/env bash
set -euo pipefail

# Default values
DEFAULT_SOCKET_PATH="snet_pkimgr.sock"
DEFAULT_CLIENT="snet_pki_client"

# Usage function
usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  -s, --socket PATH    Path to the socket (default: $DEFAULT_SOCKET_PATH)
  -c, --client PATH    Path to the client binary (default: $DEFAULT_CLIENT)
  -n, --count N        Number of policies to create (default: 10)
  -h, --help           Show this help message

Environment variables:
  SOCKET_PATH          Same as --socket
  CLIENT               Same as --client
  POLICY_COUNT         Same as --count
EOF
}

# Initialize from environment variables or defaults
SOCKET_PATH="${SOCKET_PATH:-$DEFAULT_SOCKET_PATH}"
CLIENT="${CLIENT:-$DEFAULT_CLIENT}"
POLICY_COUNT="${POLICY_COUNT:-10}"

# Parse command-line arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        -s|--socket)
            SOCKET_PATH="$2"
            shift 2
            ;;
        -c|--client)
            CLIENT="$2"
            shift 2
            ;;
        -n|--count)
            POLICY_COUNT="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage
            exit 1
            ;;
    esac
done

# Validate POLICY_COUNT is a positive integer
if ! [[ "$POLICY_COUNT" =~ ^[1-9][0-9]*$ ]]; then
    echo "Error: POLICY_COUNT must be a positive integer (got: $POLICY_COUNT)" >&2
    exit 1
fi

# Check that the client binary exists and is executable
if [ ! -x "$CLIENT" ]; then
    echo "Client $CLIENT not found or not executable" >&2
    exit 1
fi

# Check that the socket exists
if [ ! -S "$SOCKET_PATH" ]; then
    echo "Warning: Socket $SOCKET_PATH not found or not a socket" >&2
fi

echo "Using socket: $SOCKET_PATH"
echo "Using client: $CLIENT"
echo "Policy count: $POLICY_COUNT"
echo

for i in $(seq 1 "${POLICY_COUNT}"); do
    POLICY="test_policy_${i}"
    CERT_DN="CN=${POLICY}"

    echo "=== [$i/${POLICY_COUNT}] Creating policy: $POLICY ==="

    # 1. Create the policy
    CREATE_POLICY_PARAMS="{\"name\":\"$POLICY\"}"
    "$CLIENT" --connect "$SOCKET_PATH" --command "create-policy $CREATE_POLICY_PARAMS"

    # 2. Generate an RSA private key for the policy
    GEN_KEY_PARAMS="{\"name\":\"$POLICY\",\"alg\":\"rsa\",\"props\":{\"rsa_bits\":2048}}"
    "$CLIENT" --connect "$SOCKET_PATH" --command "gen-key $GEN_KEY_PARAMS"

    # 3. Generate a self-signed certificate for the CA policy
    GEN_SS_CERT_PARAMS="{\"name\":\"$POLICY\",\"cert_dn\":\"$CERT_DN\",\"cert_validity\": 365}"
    "$CLIENT" --connect "$SOCKET_PATH" --command "gen-ss-cert $GEN_SS_CERT_PARAMS"

    ENABLE_POLICY_PARAMS="{\"name\":\"$POLICY\"}"
    "$CLIENT" --connect "$SOCKET_PATH" --command "enable-policy $ENABLE_POLICY_PARAMS"
    echo "=== Policy $POLICY is ready ==="
    echo
done

echo "All ${POLICY_COUNT} policies created, RSA keys and self-signed certificates generated."