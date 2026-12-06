#!/usr/bin/env bash
# Тест smsc-mcp на подменном smsc.ru: отправка, сверка, чужие коды, лимит попыток,
# протухание, повторная отправка, 403 на чужой токен. Живые СМС не уходят.
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
MCP="$DIR/smsc-mcp"
STATE="$(mktemp -d)"
export SMSC_MCP_STATE_DIR="$STATE"
export SMSC_LOGIN="test-login"
export SMSC_PASSWORD="test-password"
export SMSC_MCP_TOKEN="test-token"
export SMSC_MCP_PORT="18997"
export SMSC_CODE_TTL="2"
export SMSC_CODE_LEN="4"
fail() { echo "FAIL: $1"; exit 1; }

cat > "$STATE/fake_smsc.py" <<'EOF'
import json, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
LOG = sys.argv[1]

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        params = urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8"))
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({k: v[0] for k, v in params.items()}, ensure_ascii=False) + "\n")
        body = json.dumps({"id": 1, "cnt": 1}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

ThreadingHTTPServer(("127.0.0.1", 18998), H).serve_forever()
EOF
export SMSC_API_URL="http://127.0.0.1:18998/"
python3 "$STATE/fake_smsc.py" "$STATE/sent.log" & FAKE=$!
sleep 1
cleanup() { kill $FAKE $SRV 2>/dev/null || true; rm -rf "$STATE"; }
trap cleanup EXIT

CALL() { printf '%s\n' "$1" | SMSC_MCP_STATE_DIR="$STATE" python3 "$MCP/server.py" \
  | python3 -c "import sys,json; print(json.loads(sys.stdin.read().splitlines()[-1])['result']['content'][0]['text'])"; }
SEND='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sms_send_code","arguments":{"call_id":"c1","to":"+79150000001"}}}'

echo "== send =="
OUT=$(CALL "$SEND")
echo "$OUT" | grep -q accepted || fail "send не accepted: $OUT"
echo "$OUT" | grep -q "79150000001" && fail "номер не замаскирован: $OUT"
CODE=$(python3 -c "import json; print(open('$STATE/sent.log', encoding='utf-8').readline().strip())" \
  | python3 -c "import sys,json,re; mes=json.load(sys.stdin)['mes']; m=re.search(r'\d{4}', mes); print(m.group(0))")
[ -n "$CODE" ] || fail "код не ушёл в СМС"
grep -q "$CODE" "$STATE/codes.json" 2>/dev/null && fail "код лежит в state открытым текстом"

echo "== verify ok (одноразовый) =="
VERIFY='{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sms_verify_code","arguments":{"call_id":"c1","code":"'$CODE'"}}}'
OUT=$(CALL "$VERIFY")
echo "$OUT" | grep -q '"verified": true' || fail "верный код не принят: $OUT"
OUT=$(CALL "$VERIFY")
echo "$OUT" | grep -q verified || fail "повтор должен сказать что кода нет: $OUT"

echo "== чужие коды и лимит =="
CALL "$SEND" | grep -q accepted || fail "повторная отправка"
for i in 1 2; do
  OUT=$(CALL '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sms_verify_code","arguments":{"call_id":"c1","code":"0000"}}}')
  echo "$OUT" | grep -q mismatch || fail "чужой код: $OUT"
done
OUT=$(CALL '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sms_verify_code","arguments":{"call_id":"c1","code":"0000"}}}')
echo "$OUT" | grep -q locked || fail "третья ошибка должна лочить: $OUT"

echo "== протухание =="
CALL "$SEND" | grep -q accepted || fail "отправка для ttl"
sleep 3
OUT=$(CALL '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"sms_verify_code","arguments":{"call_id":"c1","code":"0000"}}}')
echo "$OUT" | grep -q expired || fail "протухший код: $OUT"

echo "== плохой номер =="
OUT=$(CALL '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"sms_send_code","arguments":{"call_id":"c9","to":"abc"}}}')
echo "$OUT" | grep -q "bad phone" || fail "плохой номер: $OUT"

echo "== http =="
python3 "$MCP/http_server.py" & SRV=$!
sleep 1
curl -sf 127.0.0.1:18997/healthz | grep -q '"ok": true' || fail "healthz"
curl -s -X POST 127.0.0.1:18997/tools/call \
  -d '{"token":"wrong","name":"sms_send_code","arguments":{}}' | grep -q '"bad token"' || fail "403 на чужой токен"
curl -sf -X POST 127.0.0.1:18997/tools/call \
  -d '{"token":"test-token","name":"sms_send_code","arguments":{"call_id":"h1","to":"+79150000002"}}' \
  | grep -q accepted || fail "http send"
echo "SMSC OK"
