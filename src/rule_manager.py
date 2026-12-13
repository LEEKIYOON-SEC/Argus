import re
import json
import os
import threading
from typing import Dict, List, Optional, Tuple

import requests

import pages
import rule_license
from logger import logger

_INDEX_LOCK = threading.Lock()
_INDEX: Optional[Dict[str, List[Dict]]] = None
_INDEX_OK = False
_META: Dict = {"generated_at": ""}

_LOCAL = os.path.join(pages.DATA_DIR, "detection-rules.json")

_MAX_RULE_CHARS = 6000
_SID = re.compile(r"\bsid\s*:\s*(\d+)")


def _index() -> Dict[str, List[Dict]]:
    global _INDEX, _INDEX_OK
    if _INDEX is not None:
        return _INDEX
    with _INDEX_LOCK:
        if _INDEX is None:
            _INDEX, _INDEX_OK = _load()
    return _INDEX


def index_ok() -> bool:
    _index()
    return _INDEX_OK


def built_at() -> str:
    _index()
    return _META["generated_at"]


def indexed_ids() -> List[str]:
    return list(_index())


def detection_ids() -> List[str]:
    return [cve for cve, entries in _index().items()
            if any(isinstance(e, dict) and e.get("engine") not in LINK_ONLY_ENGINES for e in entries or [])]


def index_units() -> set:
    return {rule_license.unit_of(e) for entries in _index().values() for e in entries or [] if isinstance(e, dict)}


def _keep_meta(payload: Dict) -> None:
    _META["generated_at"] = str(payload.get("generated_at") or "")


def _load() -> Tuple[Dict[str, List[Dict]], bool]:
    try:
        payload = pages.fetch_published_json("detection-rules.json", timeout=120)
        if payload is not None:
            idx = (payload or {}).get("rules") or {}
            _keep_meta(payload or {})
            logger.info(f"탐지 룰 인덱스 로드(배포본): {len(idx):,}건")
            return idx, True
    except Exception as e:
        logger.warning(f"탐지 룰 인덱스 배포본 로드 실패({e}) → 체크아웃 사본 확인")
    try:
        with open(_LOCAL, encoding="utf-8") as f:
            payload = json.load(f) or {}
        if not isinstance(payload, dict):
            payload = {}
        idx = payload.get("rules") or {}
        _keep_meta(payload)
        logger.info(f"탐지 룰 인덱스 로드(파일): {len(idx):,}건")
        return idx, True
    except (OSError, ValueError):
        logger.warning("탐지 룰 인덱스를 받지 못했다 — '룰 없음'으로 기록하지 않는다")
        return {}, False


LINK_ONLY_ENGINES = rule_license.LINK_ONLY_ENGINES

_AUTHOR_RE = re.compile(r"^[ \t]{0,4}author[ \t]*:[ \t]*(\S.*?)[ \t]*$", re.M)


def author_of(code: str) -> str:
    m = _AUTHOR_RE.search(code or "")
    if not m:
        return ""
    name = m.group(1).strip().strip("'\"")
    return "" if name in ("|", ">", "") else name[:120]


_LINES = re.compile(r"#L(\d+)(?:-L(\d+))?$")
_CUT_MARK = "\n# … (생략 — 전체는 출처 링크 참조)"


def _overrun(rule: Dict) -> bool:
    m = _LINES.search(rule.get("url") or "")
    code = rule.get("code")
    if not m or not isinstance(code, str):
        return False
    span = int(m.group(2) or m.group(1)) - int(m.group(1)) + 1
    body = code[:-len(_CUT_MARK)] if code.endswith(_CUT_MARK) else code
    return span > 0 and len(body.splitlines()) > span


def clip(text: str) -> str:
    return text if len(text) <= _MAX_RULE_CHARS else text[:_MAX_RULE_CHARS] + _CUT_MARK


def _cut(text: str, url: str) -> str:
    m = _LINES.search(url)
    if not m:
        return text
    first = int(m.group(1))
    last = int(m.group(2) or first)
    lines = text.splitlines()
    if first < 1 or last < first or first > len(lines):
        return text
    return "\n".join(lines[first - 1:last])


def _fetch_text(entry: Dict) -> Optional[str]:
    if entry.get("code"):
        return entry["code"]
    url = entry.get("url") or ""
    raw = (_LINES.sub("", url).replace("https://github.com/", "https://raw.githubusercontent.com/")
           .replace("/blob/", "/"))
    if not raw.startswith("http"):
        return None
    try:
        resp = requests.get(raw, timeout=30, headers={"User-Agent": "argus-rules"})
        resp.raise_for_status()
        return clip(_cut(resp.text, url))
    except requests.exceptions.RequestException as e:
        logger.debug(f"룰 원문 수신 실패({raw}): {e}")
        return None


_VER_KEPT = rule_license.CROWDSEC_ENGINES
_DATE_KEPT = ("elastic",)


def _pack(entry: Dict) -> Dict:
    packed = {
        "source": entry.get("source", ""),
        "engine": entry.get("engine", ""),
        "url": entry.get("url", ""),
        "author": entry.get("author", ""),
        "license_url": entry.get("license_url", ""),
    }
    if packed["engine"] in _VER_KEPT and entry.get("ver"):
        packed["ver"] = str(entry["ver"])
    if packed["engine"] in _DATE_KEPT:
        for key in ("date", "title"):
            if entry.get(key):
                packed[key] = str(entry[key])
    return rule_license.apply(packed)


Pick = Tuple[Dict, Dict]


def _choose(entries: List[Dict]) -> Tuple[List[Pick], Dict[str, List[Pick]]]:
    queues: Dict[str, List[Pick]] = {}
    single: Dict[str, List[Pick]] = {}
    for entry in entries:
        engine = entry.get("engine", "")
        packed = _pack(entry)
        if engine in rule_license.SINGLE_DETECTION_ENGINES:
            single.setdefault(engine, []).append((entry, packed))
        elif packed.get("link_only"):
            single.setdefault(engine, [(entry, packed)])
        elif engine in rule_license.NETWORK_ENGINES:
            queues.setdefault(engine, []).append((entry, packed))
    for picks in single.values():
        picks.sort(key=lambda pick: (bool(pick[1].get("link_only")), rule_license.removed(pick[0])))
    return [pick for queue in queues.values() for pick in queue], single


def rule_key(rule: Dict) -> Tuple[str, str]:
    engine = rule.get("engine") or ""
    if engine in rule_license.NETWORK_ENGINES:
        code = (rule.get("code") or "").strip()
        m = _SID.search(code)
        return engine, f"{rule.get('source') or ''}:sid{m.group(1)}" if m else code
    return engine, rule.get("url") or ""


_REV = re.compile(r"\brev\s*:\s*(\d+)")
_SIGMA_VER = re.compile(r"^(modified|date)\s*:\s*['\"]?([^'\"\s#]+)", re.M)
_SPLUNK_VER = re.compile(r"^version\s*:\s*['\"]?([^'\"\s#]+)", re.M)
_YARAL_VER = re.compile(r"^\s*version\s*=\s*\"([^\"]+)\"", re.M)


def version(rule: Dict) -> str:
    if not isinstance(rule, dict):
        return ""
    engine = rule.get("engine") or ""
    code = rule.get("code") or ""
    if engine in rule_license.NETWORK_ENGINES:
        m = _REV.search(code)
        return m.group(1) if m else ""
    if engine == "sigma" and code:
        found = dict(_SIGMA_VER.findall(code))
        return found.get("modified") or found.get("date") or ""
    if engine in ("splunk", "sentinel") and code:
        m = _SPLUNK_VER.search(code)
        return m.group(1) if m else ""
    if engine == "secops" and code:
        m = _YARAL_VER.search(code)
        return m.group(1) if m else ""
    return str(rule.get("ver") or "")


class RuleManager:
    def __init__(self):
        logger.debug("RuleManager 초기화 (인덱스 조회 전용)")


    @staticmethod
    def lookup(cve_id: str) -> List[Dict]:
        return _index().get(cve_id.upper(), [])


    def search_public_only(self, cve_id: str) -> Tuple[Dict, bool]:
        entries = self.lookup(cve_id)
        rules: Dict = {k: None for k in rule_license.SINGLE_ENGINES}
        rules["network"] = []
        if not entries:
            return rules, True

        missed = 0
        network, single = _choose(entries)
        for entry, packed in network:
            code = _fetch_text(entry)
            if code:
                rules["network"].append({**packed, "code": code})
            else:
                missed += 1
        for engine, picks in single.items():
            found_here: List[Dict] = []
            for entry, packed in picks:
                if packed.get("link_only"):
                    found_here.append(packed)
                    continue
                code = _fetch_text(entry)
                if code:
                    found_here.append({**packed, "code": code, "author": packed["author"] or author_of(code)})
                else:
                    missed += 1
            if found_here:
                rules[engine] = found_here if engine in rule_license.SINGLE_DETECTION_ENGINES else found_here[0]

        if missed:
            logger.warning(f"  {cve_id}: 색인에 있는 룰 {missed}건의 원문을 받지 못했다 "
                           f"— '룰 없음'으로 기록하지 않는다")
            return rules, False

        found = [k for k in rule_license.SINGLE_ENGINES if rules.get(k)]
        if rules["network"]:
            found.append(f"network({len(rules['network'])})")
        if found:
            logger.info(f"  ✅ 공개 룰: {cve_id} — {', '.join(found)}")
        return rules, True


def missing(cve_id: str, snapshot) -> bool:
    network, single = _choose(RuleManager.lookup(cve_id))
    picks = [entry for entry, _ in network + [pick for group in single.values() for pick in group]]
    snap = snapshot if isinstance(snapshot, dict) else {}
    singles = [r for k, v in snap.items() if k != "network" for r in rule_license.as_list(v)]
    have = {rule_key(r): r for r in [r for r in (snap.get("network") or []) if isinstance(r, dict)] + singles}
    for entry in picks:
        old = have.get(rule_key(entry))
        if old is None:
            return True
        new_ver, old_ver = version(entry), version(old)
        if new_ver and old_ver and new_ver != old_ver:
            return True
        if entry.get("title") and entry.get("title") != old.get("title"):
            return True
    return any(_overrun(r) for r in singles)
