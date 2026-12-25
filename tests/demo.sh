#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Trong zip nop bai, script nam o project_02_test/, ma nguon o project_02_source/
if [[ -d "$ROOT_DIR/project_02_source" ]]; then
    ROOT_DIR="$ROOT_DIR/project_02_source"
fi
PYTHON="${PYTHON:-python3}"
BUILD_DIR="${1:-$ROOT_DIR/build}"
PORT="${NOTES_PORT:-18080}"
HOST="127.0.0.1"

if [[ ! -x "$BUILD_DIR/notes_client" ]]; then
    echo "[demo] Dang build du an trong $BUILD_DIR..."
    cmake -S "$ROOT_DIR" -B "$BUILD_DIR"
    cmake --build "$BUILD_DIR" -j
fi

# Server chay bang Python (FastAPI) va goi module C++ _native qua pybind11
if ! (cd "$ROOT_DIR" && "$PYTHON" -c "import fastapi, uvicorn" 2>/dev/null); then
    echo "[demo] Thieu thu vien Python. Chay: pip install -r server/ban_python/requirements.txt"
    exit 1
fi
if ! ls "$ROOT_DIR"/server/ban_python/_native*.so >/dev/null 2>&1; then
    echo "[demo] Dang bien dich module _native..."
    (cd "$ROOT_DIR" && "$PYTHON" -m server.ban_python.build_native)
fi

TMP_DIR="$(mktemp -d)"
export PEPPER="${PEPPER:-demo_pepper_secret_key}"
export JWT_SECRET="${JWT_SECRET:-demo_jwt_secret_key}"
export NOTES_DB="$TMP_DIR/notes.db"

SERVER_PID=""
cleanup() {
    if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "[demo] Khoi dong server FastAPI tai $HOST:$PORT..."
(cd "$ROOT_DIR" && exec "$PYTHON" -m server.ban_python.main --host "$HOST" --port "$PORT" --db "$NOTES_DB") >"$TMP_DIR/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 50); do
    if "$PYTHON" -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(s.connect_ex(('$HOST', $PORT)))" 2>/dev/null; then
        break
    fi
    sleep 0.2
done
if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "[demo] Server khong khoi dong duoc:"
    cat "$TMP_DIR/server.log"
    exit 1
fi
# Moi client luu khoa trong HOME tam cua demo
export HOME="$TMP_DIR"

CLI=("$BUILD_DIR/notes_client" --server "http://$HOST:$PORT")

echo "[demo] 1. Dang ky alice va bob"
"${CLI[@]}" register alice --pw "alice_pass_123"
"${CLI[@]}" register bob --pw "bob_pass_456"

echo "[demo] 2. Dang nhap alice"
"${CLI[@]}" login alice --pw "alice_pass_123"

echo "Day la ghi chu mat cua Alice!" > "$TMP_DIR/note.txt"
echo "[demo] 3. Upload ghi chu"
UP_OUT="$("${CLI[@]}" upload "$TMP_DIR/note.txt" --pw "alice_pass_123")"
echo "$UP_OUT"
NOTE_ID="$(echo "$UP_OUT" | sed -n 's/.*note_id=\([0-9][0-9]*\).*/\1/p')"
if [[ -z "$NOTE_ID" ]]; then
    echo "[demo] Khong lay duoc note_id"
    exit 1
fi

echo "[demo] 4. Xem danh sach & download kiem tra"
"${CLI[@]}" list
"${CLI[@]}" download "$NOTE_ID" "$TMP_DIR/downloaded.txt" --pw "alice_pass_123"
cmp -s "$TMP_DIR/note.txt" "$TMP_DIR/downloaded.txt"
echo "[demo] -> File download khop 100% voi file goc"

echo "[demo] 5. Tao link cong khai gioi han 1 luot xem"
PUB_URL="$("${CLI[@]}" share-link "$NOTE_ID" --expires 30 --views 1 --pw "alice_pass_123")"
echo "[demo] -> Link: $PUB_URL"
"${CLI[@]}" open-link "$PUB_URL" "$TMP_DIR/pub_out.txt"
cmp -s "$TMP_DIR/note.txt" "$TMP_DIR/pub_out.txt"
echo "[demo] -> Lan mo thu 1 thanh cong, kiem tra lan 2 (phai bi tu choi):"
if "${CLI[@]}" open-link "$PUB_URL" "$TMP_DIR/pub_out2.txt" 2>/dev/null; then
    echo "[demo] LOI: Link het luot nhung van mo duoc!"
    exit 1
fi
echo "[demo] -> Lan mo thu 2 da bi tu choi dung quy dinh"

echo "[demo] 6. Chia se E2E tu alice -> bob"
E2E_URL="$("${CLI[@]}" share-e2e "$NOTE_ID" bob --expires 60 --views 1 --pw "alice_pass_123")"
echo "[demo] -> E2E Link: $E2E_URL"

"${CLI[@]}" login bob --pw "bob_pass_456"
"${CLI[@]}" receive-e2e "$E2E_URL" "$TMP_DIR/e2e_out.txt" --pw "bob_pass_456"
cmp -s "$TMP_DIR/note.txt" "$TMP_DIR/e2e_out.txt"
echo "[demo] -> Bob mo link E2E va giai ma khop 100%"

echo "[demo] 7. Alice xoa ghi chu"
"${CLI[@]}" login alice --pw "alice_pass_123"
"${CLI[@]}" delete "$NOTE_ID"

echo "[demo] HOAN TAT DEMO THANH CONG!"
