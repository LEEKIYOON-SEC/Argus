import datetime
import json
import os
from typing import Dict, Optional, Set, Tuple

import pytz

from logger import logger

_STATE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "docs", "data", "pipeline_state.json"
)
_DB_HANDLE = None


def _db():
    global _DB_HANDLE
    if _DB_HANDLE is not None:
        return _DB_HANDLE or None
    try:
        from store import create_store
        _DB_HANDLE = create_store()
    except Exception as e:
        logger.warning(f"상태 DB 연결 실패 → 파일 경로로 진행: {e}")
        _DB_HANDLE = False
    return _DB_HANDLE or None


def _read_state() -> Dict:
    db = _db()
    if db is not None:
        state = db.get_pipeline_state()
        if state:
            return state
        logger.info("DB에 파이프라인 상태 없음 → 파일에서 이어받기 시도")

    return _read_file()


def _read_file() -> Dict:
    try:
        with open(_STATE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_state(changes: Dict) -> None:
    db = _db()
    if db is not None and db.set_pipeline_state(changes):
        return
    data = _read_file()
    for key, value in changes.items():
        if value is None:
            data.pop(key, None)
        else:
            data[key] = value
    try:
        os.makedirs(os.path.dirname(_STATE_PATH), exist_ok=True)
        with open(_STATE_PATH, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1, sort_keys=True)
    except OSError as e:
        logger.warning(f"상태 파일 저장 실패: {e}")


def read_watermark() -> Optional[datetime.datetime]:
    wm = _read_state().get("last_processed_until")
    if wm:
        try:
            return datetime.datetime.fromisoformat(str(wm).replace("Z", "+00:00"))
        except ValueError:
            logger.warning(f"워터마크 파싱 실패({wm!r}) → 부트스트랩")
    return None


def read_failure_state() -> Tuple[Dict[str, int], Dict[str, str]]:
    data = _read_state()
    fails = data.get("failures") or {}
    quarantined = data.get("quarantined") or {}
    return (
        {k: int(v) for k, v in fails.items() if isinstance(v, (int, float))},
        {k: str(v) for k, v in quarantined.items()},
    )


def read_rpd_state() -> Dict[str, Dict[str, int]]:
    rpd = _read_state().get("rpd")
    return rpd if isinstance(rpd, dict) else {}


def iso_after(ts: str, cutoff: datetime.datetime) -> bool:
    try:
        return datetime.datetime.fromisoformat(str(ts).replace("Z", "+00:00")) >= cutoff
    except ValueError:
        return True


def active_quarantine(quarantined: Dict[str, str], retry_after_hours: int) -> Set[str]:
    now = datetime.datetime.now(pytz.UTC)
    active = set()
    for cid, ts in quarantined.items():
        try:
            when = datetime.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        except ValueError:
            continue
        if (now - when) < datetime.timedelta(hours=retry_after_hours):
            active.add(cid)
    return active


def write_watermark(dt_utc: datetime.datetime,
                    failures: Optional[Dict[str, int]] = None,
                    quarantined: Optional[Dict[str, str]] = None) -> None:
    mark = dt_utc.astimezone(pytz.UTC).isoformat()
    _write_state({"last_processed_until": mark, "failures": failures or None, "quarantined": quarantined or None})
    logger.info(f"워터마크 저장: {mark}")


def read_backfill_cursor() -> str:
    v = _read_state().get("translation_scan_after")
    return v if isinstance(v, str) else ""


def write_backfill_cursor(after: str) -> None:
    _write_state({"translation_scan_after": str(after or ""), "translation_scan_offset": None})


_RPD_KEEP_HOURS = 25


def merge_rpd_state(delta: Dict[str, Dict[str, int]],
                    now: Optional[datetime.datetime] = None) -> None:
    grown = {api: {k: int(v) for k, v in (b or {}).items() if isinstance(v, (int, float)) and int(v) > 0}
             for api, b in (delta or {}).items() if isinstance(b, dict)}
    grown = {api: b for api, b in grown.items() if b}
    if not grown:
        return
    cutoff = ((now or datetime.datetime.now(pytz.UTC)).astimezone(pytz.UTC)
              - datetime.timedelta(hours=_RPD_KEEP_HOURS)).strftime("%Y-%m-%dT%H")
    stored = read_rpd_state()
    merged: Dict[str, Dict[str, int]] = {}
    for api in set(stored) | set(grown):
        buckets = {str(k): int(v) for k, v in (stored.get(api) or {}).items()
                   if isinstance(v, (int, float)) and int(v) > 0} if isinstance(stored.get(api), dict) else {}
        for key, count in grown.get(api, {}).items():
            buckets[key] = buckets.get(key, 0) + count
        buckets = {k: v for k, v in buckets.items() if k >= cutoff}
        if buckets:
            merged[api] = buckets
    _write_state({"rpd": merged or None})


def read_rule_update_baseline() -> str:
    v = _read_state().get("rule_update_baseline")
    return v if isinstance(v, str) else ""


def write_rule_update_baseline(built_at: str) -> None:
    _write_state({"rule_update_baseline": built_at})


def read_rule_window_baseline() -> str:
    v = _read_state().get("rule_window_baseline")
    return v if isinstance(v, str) else ""


def write_rule_window_baseline(at: str) -> None:
    _write_state({"rule_window_baseline": at})


def read_rule_units_seen() -> Dict[str, str]:
    v = _read_state().get("rule_units_seen")
    return {str(k): str(t) for k, t in v.items()} if isinstance(v, dict) else {}


def write_rule_units_seen(seen: Dict[str, str]) -> None:
    _write_state({"rule_units_seen": dict(seen)})