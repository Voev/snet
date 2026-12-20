#!/usr/bin/env bash
set -euo pipefail

# Socket path and client binary — adjust as needed
SOCKET_PATH="/home/voev/snet_pkimgr.sock"
CLIENT="/home/voev/sources/snet/build/Debug/bin/snet_pki_client"

# Check that the client binary exists and is executable
if [ ! -x "$CLIENT" ]; then
    echo "Client $CLIENT not found or not executable"
    exit 1
fi

POLICY_COUNT=10

for i in $(seq 1 ${POLICY_COUNT}); do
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
