"""smsc-mcp: MCP-сервер кодов подтверждения через smsc.ru (только стандартная библиотека).

Инструменты:
- sms_send_code(call_id, to): сгенерировать код, отправить СМС, запомнить только
  хеш. Возвращает accepted + expires_in. Сам код не возвращается никогда.
- sms_verify_code(call_id, code): сверить код. Успех — одноразовый: код сгорает,
  возвращается verified:true. Неуспех — тратит попытку.

Правила:
- код живёт SMSC_CODE_TTL секунд (по умолчанию 300), попыток SMSC_MAX_ATTEMPTS
  (по умолчанию 3); истёк или исчерпан — только новая отправка;
- повторная отправка на тот же call_id гасит предыдущий код;
- код не пишется в логи, транскрипты и карточки — возвращается только ok/failed;
- номер нормализуем к +7 (10 цифр РФ или 11 с 7/8 в начале), остальное отклоняем.

Транспорт: построчный JSON-RPC по stdio (+ http_server.py поверх тех же функций).
"""

import fcntl
from functools import wraps
import hashlib
import hmac
import json
import os
import secrets
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import code_formats  # noqa: E402
import smsc  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
STATE_DIR = os.environ.get("SMSC_MCP_STATE_DIR",
                           os.path.join(HERE, "state"))
CODE_TTL = int(os.environ.get("SMSC_CODE_TTL", "300"))
CODE_LEN = int(os.environ.get("SMSC_CODE_LEN", "4"))
CODE_FORMAT = os.environ.get("SMSC_CODE_FORMAT", "digits").strip().lower()
if CODE_FORMAT not in {"digits", "words"}:
    raise SystemExit("SMSC_CODE_FORMAT must be digits or words")
MAX_ATTEMPTS = int(os.environ.get("SMSC_MAX_ATTEMPTS", "3"))

TOOLS = [
    {"name": "sms_send_code",
     "description": ("Отправить код подтверждения на номер. Привязывается к call_id, "
                     "живёт 5 минут, попыток 3. Сам код не возвращается. Повторная "
                     "отправка гасит предыдущий код."),
     "inputSchema": {"type": "object",
                     "properties": {"call_id": {"type": "string"}, "to": {"type": "string"}},
                     "required": ["call_id", "to"]}},
    {"name": "sms_verify_code",
     "description": ("Сверить код из СМС. Успех одноразовый: код сгорает. "
                     "Возвращает verified true/false и остаток попыток."),
     "inputSchema": {"type": "object",
                     "properties": {"call_id": {"type": "string"}, "code": {"type": "string"}},
                     "required": ["call_id", "code"]}},
]


def store_path():
    return os.path.join(STATE_DIR, "codes.json")


def load_store():
    try:
        with open(store_path(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_store(store):
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".codes-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(store, fh, ensure_ascii=False)
        os.replace(tmp, store_path())
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def serialized(call):
    """One read-modify-write at a time across HTTP threads and stdio processes."""
    @wraps(call)
    def run(*args, **kwargs):
        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
        fd = os.open(os.path.join(STATE_DIR, "codes.lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            return call(*args, **kwargs)
        finally:
            os.close(fd)
    return run


def digest_code(salt, code):
    return hashlib.sha256((salt + code).encode()).hexdigest()


def norm_phone(to):
    digits = "".join(c for c in (to or "") if c.isdigit())
    if len(digits) == 10:
        digits = "7" + digits
    elif len(digits) == 11 and digits[0] == "8":
        digits = "7" + digits[1:]
    if len(digits) != 11 or not digits.startswith("7"):
        return ""
    return "+" + digits


def mask_phone(phone):
    return phone[:2] + "•••" + phone[-4:] if len(phone) >= 6 else "•••"


@serialized
def call_sms_send_code(call_id, to):
    if not call_id:
        return {"ok": False, "error": "need call_id"}
    phone = norm_phone(to)
    if not phone:
        return {"ok": False, "error": "bad phone, need +7XXXXXXXXXX"}
    store = load_store()
    previous = store.get(call_id)
    code = code_formats.generate(CODE_FORMAT, CODE_LEN)
    while previous and hmac.compare_digest(digest_code(previous["salt"], code), previous["digest"]):
        code = code_formats.generate(CODE_FORMAT, CODE_LEN)
    salt = secrets.token_hex(16)
    try:
        smsc.send(phone, f"Код: {code}")
    except smsc.SmscError:
        # Never pass provider error text back to the caller: it may echo SMS content.
        return {"ok": False, "error": "smsc_delivery_not_confirmed"}
    now = int(time.time())
    store = {key: entry for key, entry in store.items() if entry.get("expires_at", 0) > now}
    store[call_id] = {"format": CODE_FORMAT, "salt": salt, "digest": digest_code(salt, code),
                      "expires_at": now + CODE_TTL, "attempts_left": MAX_ATTEMPTS}
    save_store(store)
    return {"ok": True, "accepted": True, "call_id": call_id,
            "to": mask_phone(phone), "expires_in": CODE_TTL}


@serialized
def call_sms_verify_code(call_id, code):
    if not call_id or not code:
        return {"ok": False, "error": "need call_id and code"}
    store = load_store()
    entry = store.get(call_id)
    if not entry:
        return {"ok": True, "verified": False, "error": "no_code_for_call"}
    if entry.get("verified"):
        return {"ok": False, "error": "already_verified"}
    if int(time.time()) >= int(entry.get("expires_at", 0)):
        store.pop(call_id, None)
        save_store(store)
        return {"ok": True, "verified": False, "error": "expired"}
    if int(entry.get("attempts_left", 0)) <= 0:
        store.pop(call_id, None)
        save_store(store)
        return {"ok": True, "verified": False, "error": "locked"}
    guess = code_formats.normalize(code, entry.get("format", "digits"))
    expect = bool(guess) and hmac.compare_digest(digest_code(entry["salt"], guess), entry["digest"])
    if expect:
        store.pop(call_id, None)
        save_store(store)
        return {"ok": True, "verified": True, "call_id": call_id}
    entry["attempts_left"] = int(entry["attempts_left"]) - 1
    if entry["attempts_left"] <= 0:
        store.pop(call_id, None)
        save_store(store)
        return {"ok": True, "verified": False,
                "error": "locked", "attempts_left": 0}
    save_store(store)
    return {"ok": True, "verified": False,
            "error": "mismatch", "attempts_left": entry["attempts_left"]}


def respond(req_id, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": req_id}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def call_tool(name, args):
    if name == "sms_send_code":
        return call_sms_send_code(args.get("call_id", ""), args.get("to", ""))
    if name == "sms_verify_code":
        return call_sms_verify_code(args.get("call_id", ""), args.get("code", ""))
    return {"ok": False, "error": f"unknown tool {name}"}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            continue
        method = req.get("method", "")
        req_id = req.get("id")
        params = req.get("params", {}) or {}
        if method == "initialize":
            respond(req_id, {"protocolVersion": "2024-11-05",
                             "capabilities": {"tools": {}},
                             "serverInfo": {"name": "smsc-mcp", "version": "0.1"}})
        elif method in ("notifications/initialized",):
            continue
        elif method == "tools/list":
            respond(req_id, {"tools": TOOLS})
        elif method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments", {}) or {}
            if name in ("sms_send_code", "sms_verify_code"):
                out = call_tool(name, args)
                respond(req_id, {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}]})
            else:
                respond(req_id, error={"code": -32601, "message": f"unknown tool {name}"})
        else:
            if req_id is not None:
                respond(req_id, error={"code": -32601, "message": f"unknown method {method}"})


if __name__ == "__main__":
    main()
