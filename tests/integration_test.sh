#!/usr/bin/env bash
# connettilo end-to-end integration test
# Tests: keygen -> serve -> connect -> verify encrypted channel

set -e

BIN="${BIN:-./target/debug/connettilo}"
TEST_DIR="$(mktemp -d)"
ALICE_DIR="$TEST_DIR/alice"
BOB_DIR="$TEST_DIR/bob"
SERVE_LOG="$TEST_DIR/serve.log"
CONNECT_LOG="$TEST_DIR/connect.log"

cleanup() {
    kill $SERVE_PID $CONNECT_PID 2>/dev/null || true
    rm -rf "$TEST_DIR"
}
trap cleanup EXIT

echo "=== connettilo integration test ==="
echo "Test dir: $TEST_DIR"
echo ""

# Check binary exists
if [ ! -f "$BIN" ]; then
    echo "Error: binary not found at $BIN"
    echo "Run: cargo build"
    exit 1
fi

# Step 1: Generate identities
echo "--- Step 1: Key generation ---"
$BIN --keys "$ALICE_DIR" keygen > /dev/null 2>&1
$BIN --keys "$BOB_DIR" keygen > /dev/null 2>&1
ALICE_IPV6=$($BIN --keys "$ALICE_DIR" show 2>/dev/null | grep 'IPv6:' | awk '{print $2}')
BOB_IPV6=$($BIN --keys "$BOB_DIR" show 2>/dev/null | grep 'IPv6:' | awk '{print $2}')
BOB_KEM=$(cat "$BOB_DIR/connettilo.kem.pub" | xxd -p | tr -d '\n')
echo "Alice IPv6: $ALICE_IPV6"
echo "Bob IPv6:   $BOB_IPV6"
echo ""

# Step 2: Start Bob as serve
echo "--- Step 2: Starting Bob (serve) ---"
$BIN --keys "$BOB_DIR" serve --port 41801 > "$SERVE_LOG" 2>&1 &
SERVE_PID=$!
sleep 2
if ! kill -0 $SERVE_PID 2>/dev/null; then
    echo "Error: serve failed to start"
    cat "$SERVE_LOG"
    exit 1
fi
echo "Bob serve running (PID $SERVE_PID)"
echo ""

# Step 3: Alice connects to Bob
echo "--- Step 3: Alice connecting to Bob ---"
$BIN --keys "$ALICE_DIR" connect 127.0.0.1 --peer-port 41801 \
    --kem-key "$BOB_KEM" --port 41800 > "$CONNECT_LOG" 2>&1 &
CONNECT_PID=$!
sleep 6

# Step 4: Verify connection
echo "--- Step 4: Verifying connection ---"
echo ""

if grep -q "Connected! Encrypted channel established" "$CONNECT_LOG"; then
    echo "PASS: Alice connected successfully"
else
    echo "FAIL: Alice did not connect"
    echo "--- Connect log ---"
    cat "$CONNECT_LOG"
    exit 1
fi

if grep -q "Peer added to routing table" "$SERVE_LOG"; then
    echo "PASS: Bob added Alice to routing table"
else
    echo "FAIL: Bob did not add Alice to routing table"
    echo "--- Serve log ---"
    cat "$SERVE_LOG"
    exit 1
fi

if grep -q "Handshake complete" "$CONNECT_LOG"; then
    echo "PASS: PQ Noise handshake completed"
else
    echo "FAIL: Handshake did not complete"
    exit 1
fi

# Verify IPv6 exchange
if grep -q "Peer IPv6: $BOB_IPV6" "$CONNECT_LOG"; then
    echo "PASS: Alice learned Bob's IPv6 correctly"
else
    echo "FAIL: Alice did not learn Bob's IPv6"
    exit 1
fi

if grep -q "Peer IPv6: $ALICE_IPV6" "$SERVE_LOG"; then
    echo "PASS: Bob learned Alice's IPv6 correctly"
else
    echo "FAIL: Bob did not learn Alice's IPv6"
    exit 1
fi

echo ""
echo "=== All tests passed! ==="
echo ""
echo "--- Connect log ---"
cat "$CONNECT_LOG"
echo ""
echo "--- Serve log ---"
cat "$SERVE_LOG"
