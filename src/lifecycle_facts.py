import datetime
import json
import os
import shutil
import subprocess
from typing import Dict, List, Optional

from fields import meaningful
from logger import logger

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HELPER = os.path.join(_ROOT, "src", "eol_facts.js")
LIFECYCLE = os.path.join(_ROOT, "data", "lifecycle.json")
ALIASES = os.path.join(_ROOT, "data", "lifecycle_aliases.json")
_TIMEOUT = 20
_MAX_LINES = 6
_ORDER = {"EOL": 0, "EXTENDED_SUPPORT": 1, "SECURITY_SUPPORT": 2, "ACTIVE": 3}

_disabled = False


def _today() -> str:
    return datetime.datetime.now(datetime.timezone.utc).date().isoformat()


def format_lines(entries: List[Dict]) -> List[str]:
    out: List[str] = []
    known = [e for e in entries if isinstance(e, dict) and e.get("status") in _ORDER]
    for e in sorted(known, key=lambda e: _ORDER[e["status"]]):
        name = " ".join(x for x in (str(e.get("product") or "").strip(), str(e.get("cycle") or "").strip()) if x)
        if not name:
            continue
        eol = str(e.get("eol_date") or "").strip()
        status = e["status"]
        if status == "EOL":
            text = f"지원 종료(EOL{' ' + eol if eol else ''}) — 보안 업데이트 없음"
        elif status == "EXTENDED_SUPPORT":
            ext = str(e.get("extended_support_end") or "").strip()
            text = f"일반 지원 종료(EOL{' ' + eol if eol else ''}) · 유료 연장 지원 중" + (f"({ext}까지)" if ext else "")
        elif status == "SECURITY_SUPPORT":
            text = "보안 업데이트만 지원" + (f"({eol}까지)" if eol else "")
        else:
            text = "지원 중" + (f"(예정 종료일 {eol})" if eol else "")
        supported = [str(c) for c in e.get("supported") or [] if str(c).strip()]
        if supported and status in ("EOL", "EXTENDED_SUPPORT"):
            text += f" · 아직 지원되는 판: {', '.join(supported)}"
        line = f"- {name}: {text}"
        if line not in out:
            out.append(line)
    more = len(out) - _MAX_LINES
    return out[:_MAX_LINES] + ([f"- (+{more} more)"] if more > 0 else [])


def lines_for(cve: Dict, fixes: Optional[Dict] = None) -> Optional[List[str]]:
    global _disabled
    if _disabled:
        return None
    node = shutil.which("node")
    if not node or not os.path.exists(LIFECYCLE) or not os.path.exists(HELPER):
        _disabled = True
        logger.warning(f"제품 수명주기 판정을 쓸 수 없다(node {'있음' if node else '없음'} · "
                       f"{os.path.basename(LIFECYCLE)} {'있음' if os.path.exists(LIFECYCLE) else '없음'}) — "
                       f"이번 실행의 AI 분석은 수명주기 근거 없이 만든다")
        return None
    affected = [{"vendor": meaningful(a.get("vendor")) or "", "product": meaningful(a.get("product")) or "",
                 "versions": meaningful(a.get("versions")) or ""}
                for a in cve.get("affected") or [] if isinstance(a, dict)]
    payload = {"today": _today(), "affected": affected, "packages": fixes if isinstance(fixes, dict) else {}}
    try:
        done = subprocess.run([node, HELPER, LIFECYCLE, ALIASES], input=json.dumps(payload, ensure_ascii=False),
                              capture_output=True, text=True, timeout=_TIMEOUT, encoding="utf-8")
        if done.returncode != 0:
            raise RuntimeError((done.stderr or "").strip()[-300:] or f"종료 코드 {done.returncode}")
        result = json.loads(done.stdout or "{}")
    except Exception as e:
        _disabled = True
        logger.warning(f"제품 수명주기 판정(Node)이 실패했다 — 이번 실행의 AI 분석은 수명주기 근거 없이 만든다: {e}")
        return None
    return format_lines(result.get("entries") or [])
