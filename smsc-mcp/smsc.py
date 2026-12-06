"""Клиент smsc.ru для smsc-mcp (только стандартная библиотека).

Учётка: SMSC_LOGIN / SMSC_PASSWORD из окружения, иначе файл
~/.local/share/smsc/credentials.json (0600) — его кладёт существующий
интейк smsc-setup, руками в репо секреты не пишем.
Отправитель: SMSC_SENDER (опционально). СМС с кодами с дефолтного отправителя
могут висеть в статусе «отправлено» — для кодов нужен зарегистрированный
подписант (см. README).
"""

import json
import os
import urllib.parse
import urllib.request
from pathlib import Path

API_URL = os.environ.get("SMSC_API_URL", "https://smsc.ru/sys/send.php")
CREDS_FILE = Path(os.environ.get(
    "SMSC_CREDENTIALS_FILE",
    str(Path.home() / ".local/share/smsc/credentials.json")))


class SmscError(RuntimeError):
    pass


def credentials():
    login = os.environ.get("SMSC_LOGIN", "")
    password = os.environ.get("SMSC_PASSWORD", "")
    if login and password:
        return login, password
    try:
        cred = json.loads(CREDS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SmscError("нет учётки smsc: задай SMSC_LOGIN/SMSC_PASSWORD") from exc
    if not cred.get("smsc_login") or not cred.get("smsc_password"):
        raise SmscError("битый файл учётки smsc")
    return cred["smsc_login"], cred["smsc_password"]


def send(phones, message, sender=""):
    login, password = credentials()
    params = {"login": login, "psw": password, "phones": phones,
              "mes": message, "charset": "utf-8", "fmt": 3}
    if sender or os.environ.get("SMSC_SENDER", ""):
        params["sender"] = sender or os.environ["SMSC_SENDER"]
    req = urllib.request.Request(
        API_URL, data=urllib.parse.urlencode(params).encode("utf-8"))
    try:
        with urllib.request.urlopen(req, timeout=25) as res:
            data = json.loads(res.read().decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise SmscError(f"smsc недоступен: {exc}") from None
    if not isinstance(data, dict):
        raise SmscError("smsc вернул не JSON-объект")
    if "error" in data:
        raise SmscError(f"smsc отклонил: {data.get('error')} (code {data.get('error_code')})")
    return data
