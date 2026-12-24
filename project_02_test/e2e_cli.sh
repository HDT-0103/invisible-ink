#!/usr/bin/env bash
# Kiểm thử đầu-cuối qua CLI thật: chạy server thật (SQLite tạm) và các lệnh `client`
# của 3 người dùng (alice, bob, eve), mỗi người một --data-dir riêng.
# Bao phủ 4 mảng: Auth, AES-256-GCM, URL chia sẻ, E2EE. Thoát với mã khác 0 nếu có bước sai.
#
# Dùng: e2e_cli.sh <thư_mục_source>   (run_all_tests.sh tự truyền tham số này)
set -uo pipefail
for c in curl sqlite3; do command -v "$c" >/dev/null || { echo "Thiếu công cụ: $c"; exit 1; }; done

SRC="$(cd "${1:?cần đường dẫn tới thư mục source}" && pwd)"
SERVER_BIN="$SRC/target/debug/server"
CLIENT_BIN="$SRC/target/debug/client"
WORK="$(mktemp -d)"
command -v cygpath >/dev/null && WORK="$(cygpath -m "$WORK")"
PORT=$((20000 + RANDOM % 20000))
URL="http://127.0.0.1:$PORT"
PASS=0
FAIL=0

cleanup() {
    if [[ -n "${SERVER_PID:-}" ]]; then
        kill "$SERVER_PID" 2>/dev/null
        wait "$SERVER_PID" 2>/dev/null
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT

C() { "$CLIENT_BIN" --server "$URL" "$@"; }

# check <mô tả> <lệnh...>: lệnh phải thành công.
check() {
    local name="$1"; shift
    if "$@" >"$WORK/out" 2>&1; then
        echo "  PASS  $name"; PASS=$((PASS + 1))
    else
        echo "  FAIL  $name"; sed 's/^/        /' "$WORK/out"; FAIL=$((FAIL + 1))
    fi
}

# check_fails <mô tả> <chuỗi lỗi mong đợi> <lệnh...>: lệnh phải thất bại với lỗi đó.
check_fails() {
    local name="$1" expected="$2"; shift 2
    if "$@" >"$WORK/out" 2>&1; then
        echo "  FAIL  $name (lệnh lẽ ra phải bị từ chối)"; FAIL=$((FAIL + 1))
    elif grep -q -- "$expected" "$WORK/out"; then
        echo "  PASS  $name"; PASS=$((PASS + 1))
    else
        echo "  FAIL  $name (thiếu '$expected')"; sed 's/^/        /' "$WORK/out"; FAIL=$((FAIL + 1))
    fi
}

same_file() { cmp -s "$1" "$2"; }

echo "== Khởi động server tại $URL =="
DATABASE_URL="sqlite://$WORK/e2e.db?mode=rwc" \
SERVER_PEPPER="e2e-pepper-e2e-pepper-e2e-pepper-0001" \
JWT_SECRET="e2e-jwt-secret-e2e-jwt-secret-e2e-0001" \
SERVER_ADDR="127.0.0.1:$PORT" \
    "$SERVER_BIN" >"$WORK/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 50); do
    curl -sf "$URL/health" >/dev/null 2>&1 && break
    sleep 0.2
done
curl -sf "$URL/health" >/dev/null || { echo "server không khởi động được"; cat "$WORK/server.log"; exit 1; }

A=(--data-dir "$WORK/alice"); B=(--data-dir "$WORK/bob"); E=(--data-dir "$WORK/eve")
printf 'Bí mật chỉ Bob đọc được\n' >"$WORK/memo.txt"
head -c 300000 /dev/urandom >"$WORK/blob.bin"

echo "== [AUTH] Đăng ký, đăng nhập =="
check "alice đăng ký" C "${A[@]}" register --username alice --password "alice-pass-123456"
check "bob đăng ký" C "${B[@]}" register --username bob --password "bob-pass-1234567"
check "eve đăng ký" C "${E[@]}" register --username eve --password "eve-pass-1234567"
check_fails "trùng tên đăng ký → 409" "409" C "${E[@]}" register --username alice --password "whatever-123456"
check_fails "sai mật khẩu → 401" "401" C "${E[@]}" login --username alice --password "wrong-password-1"
check "alice đăng nhập lại" C "${A[@]}" login --username alice --password "alice-pass-123456"

echo "== [AES] Mã hoá tại client, tải lên, tải về =="
NOTE=$(C "${A[@]}" upload --file "$WORK/memo.txt" | awk '/Note ID/{print $4}')
BLOB=$(C "${A[@]}" upload --file "$WORK/blob.bin" | awk '/Note ID/{print $4}')
check "upload trả note_id" test -n "$NOTE" -a -n "$BLOB"
check "tải về văn bản đúng từng byte" C "${A[@]}" download --note-id "$NOTE" --out "$WORK/memo.out"
check "  └ nội dung khớp" same_file "$WORK/memo.txt" "$WORK/memo.out"
check "tải về tệp nhị phân 300 KB" C "${A[@]}" download --note-id "$BLOB" --out "$WORK/blob.out"
check "  └ nội dung khớp" same_file "$WORK/blob.bin" "$WORK/blob.out"
check "DB không chứa bản rõ" bash -c "! sqlite3 '$WORK/e2e.db' 'SELECT ciphertext FROM notes' | grep -aq 'Bí mật'"
check_fails "eve tải note của alice → 403" "403" C "${E[@]}" download --note-id "$NOTE" --key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA

echo "== [URL] Link chia sẻ tạm thời =="
SHARE_URL=$(C "${A[@]}" share --note-id "$NOTE" --max-views 1 | awk '/URL/{print $3}')
check "tạo link có #key=" grep -q "#key=" <<<"$SHARE_URL"
check "người lạ mở link lần 1" C --data-dir "$WORK/guest" fetch-share --url "$SHARE_URL" --out "$WORK/shared.out"
check "  └ nội dung khớp" same_file "$WORK/memo.txt" "$WORK/shared.out"
check_fails "mở lần 2 vượt max_views → 410" "410" C --data-dir "$WORK/guest" fetch-share --url "$SHARE_URL" --out "$WORK/shared2.out"
C "${A[@]}" share --note-id "$NOTE" --max-views 5 >"$WORK/share2.txt"
TOKEN_URL=$(awk '/URL/{print $3}' "$WORK/share2.txt")
TOKEN=$(awk '/Token/{print $3}' "$WORK/share2.txt")
check "alice thu hồi link" C "${A[@]}" revoke --token "$TOKEN"
check_fails "mở link đã thu hồi → 410" "410" C --data-dir "$WORK/guest" fetch-share --url "$TOKEN_URL" --out "$WORK/shared3.out"

echo "== [E2EE] Chia sẻ đầu-cuối X25519 =="
FP=$(C "${B[@]}" e2ee-fingerprint)
check "bob có fingerprint 64 hex" grep -Eq '^([0-9a-f]{4} ){15}[0-9a-f]{4}$' <<<"$FP"
check_fails "fingerprint sai → huỷ, không gửi" "fingerprint mismatch" C "${A[@]}" e2ee-share --note-id "$NOTE" --recipient bob --fingerprint "0000 1111"
check "share cho bob với fingerprint đúng" C "${A[@]}" e2ee-share --note-id "$NOTE" --recipient bob --fingerprint "$FP"
check "bob mở inbox" C "${B[@]}" e2ee-inbox --out-dir "$WORK/bob_out"
check "  └ nội dung khớp" same_file "$WORK/memo.txt" "$WORK/bob_out/memo.txt"
check "mở lần 2 không ghi đè (memo (1).txt)" bash -c "'$CLIENT_BIN' --server '$URL' --data-dir '$WORK/bob' e2ee-inbox --out-dir '$WORK/bob_out' && test -f '$WORK/bob_out/memo (1).txt'"
check "inbox eve rỗng" grep -q "empty" <(C "${E[@]}" e2ee-inbox --out-dir "$WORK/eve_out")
check_fails "eve không có khoá AES để share note của alice" "no local AES key" C "${E[@]}" e2ee-share --note-id "$NOTE" --recipient bob
check_fails "tự share cho mình → 400" "400" C "${A[@]}" e2ee-share --note-id "$NOTE" --recipient alice
check_fails "người nhận không tồn tại → 404" "404" C "${A[@]}" e2ee-share --note-id "$NOTE" --recipient ghost
cp "$WORK/bob/session.json" "$WORK/eve/session.json"
check_fails "eve có JWT của bob nhưng không có khoá X25519" "no E2EE identity key" C "${E[@]}" e2ee-inbox --out-dir "$WORK/eve_out"
if [[ "$(uname)" != MINGW* && "$(uname)" != CYGWIN* ]]; then
    check "identity_key.json quyền 600" bash -c "ls -l '$WORK/bob/identity_key.json' | grep -q '^-rw-------'"
fi
check "DB e2ee_shares: wrapped 48 B, nonce 12 B" bash -c "[[ \$(sqlite3 '$WORK/e2e.db' 'SELECT DISTINCT length(encrypted_note_key) || char(47) || length(key_nonce) FROM e2ee_shares') == 48/12 ]]"
check "xoá note → inbox bob rỗng (cascade)" bash -c "'$CLIENT_BIN' --server '$URL' --data-dir '$WORK/alice' delete --note-id '$NOTE' && '$CLIENT_BIN' --server '$URL' --data-dir '$WORK/bob' e2ee-inbox | grep -q empty"

echo
echo "E2E CLI: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]
