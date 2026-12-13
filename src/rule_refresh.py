import datetime
import os
import re
import time
from collections import OrderedDict
from typing import Callable, Dict, List, Optional, Tuple

import rule_license
from logger import logger
from rule_manager import rule_key, version

RULE_KEYS = ("network",) + rule_license.SINGLE_ENGINES
DETECTION_KEYS = ("network",) + rule_license.SINGLE_DETECTION_ENGINES
CHECK_KEYS = ("nuclei",)
SETTLE = datetime.timedelta(hours=1)


def has_detection(rules) -> bool:
    return isinstance(rules, dict) and any(rules.get(k) for k in DETECTION_KEYS)


def found_kind(rules) -> Optional[str]:
    if has_detection(rules):
        return "detection"
    if isinstance(rules, dict) and any(rules.get(k) for k in CHECK_KEYS):
        return "check"
    return None


def _when(ts) -> Optional[datetime.datetime]:
    try:
        d = datetime.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return d if d.tzinfo else d.replace(tzinfo=datetime.timezone.utc)


def _order(row: Dict):
    return (not row.get("is_kev"), -(row.get("cvss_score") or 0), -(row.get("epss_score") or 0), row["id"])


def due(rows: Dict[str, Dict], built_at: str,
        missing: Callable[[str, object], bool]) -> Tuple[List[Dict], List[Dict]]:
    built = _when(built_at)
    if built is None:
        return [], []
    fresh: List[Dict] = []
    known: List[Dict] = []
    for row in rows.values():
        last = _when(row.get("last_rule_check_at"))
        if last is not None and last >= built + SETTLE:
            continue
        if not missing(row["id"], row.get("rules_snapshot")):
            continue
        (known if has_detection(row.get("rules_snapshot")) else fresh).append(row)
    return sorted(fresh, key=_order), sorted(known, key=_order)


def plan(db, ids: List[str], built_at: str, max_recheck: int,
         missing: Callable[[str, object], bool]) -> Tuple[List[Dict], List[Dict]]:
    fresh: List[Dict] = []
    known: List[Dict] = []
    if ids and built_at:
        try:
            fresh, known = due(db.get_rule_rows(ids), built_at, missing)
            logger.info(f"색인에는 있는데 화면에 없는 룰 — 룰이 없던 CVE {len(fresh):,}건 · "
                        f"이미 룰이 있던 CVE {len(known):,}건")
        except Exception as e:
            logger.warning(f"룰이 빠진 CVE 조회 실패({e}) — 기존 재확인만 한다")
    fresh = fresh[:max(0, max_recheck)]
    picked = {r["id"] for r in fresh}
    rest = max_recheck - len(fresh)
    regular = [r for r in db.get_rule_recheck_candidates(limit=rest) if r["id"] not in picked] if rest > 0 else []
    return fresh + regular, known


def after(built_at: str, baseline: str) -> bool:
    a, b = _when(built_at), _when(baseline)
    return a is not None and b is not None and a > b


LEGACY_UNITS = frozenset(("sigma", "nuclei", "splunk", "yara", "snort2", "snort3", "suricata5", "suricata7"))
QUIET = datetime.timedelta(hours=36)


def quiet_units(units, built_at: str, seen: Dict[str, str]) -> Tuple[frozenset, Dict[str, str]]:
    built = _when(built_at)
    if built is None:
        return frozenset(), seen
    table = dict(seen)
    for unit in sorted(set(units) - LEGACY_UNITS):
        table.setdefault(unit, built_at)
    quiet = frozenset(u for u in set(units) - LEGACY_UNITS
                      if _when(table[u]) is None or built <= _when(table[u]) + QUIET)
    return quiet, table


def window_cutoff(baseline: str, days: int) -> Optional[datetime.datetime]:
    when = _when(baseline)
    return when - datetime.timedelta(days=days) if when is not None else None


def outside_before(row: Dict, cutoff: Optional[datetime.datetime]) -> bool:
    if cutoff is None:
        return False
    when = _when(row.get("updated_at"))
    return when is not None and when < cutoff


def without(rules, units) -> Dict:
    if not units or not isinstance(rules, dict):
        return rules
    out: Dict = {}
    for key, value in rules.items():
        if key == "network":
            out[key] = [r for r in value or [] if isinstance(r, dict) and rule_license.unit_of(r) not in units]
        elif isinstance(value, list):
            kept = [r for r in rule_license.as_list(value) if rule_license.unit_of(r) not in units]
            out[key] = kept or None
        elif isinstance(value, dict) and rule_license.unit_of(value) in units:
            out[key] = None
        else:
            out[key] = value
    return out


_NET_TITLES = {"snort2": "Snort 2.9", "snort3": "Snort 3", "suricata5": "Suricata 5", "suricata7": "Suricata 7"}


def found_labels(rules) -> List[str]:
    snap = rules if isinstance(rules, dict) else {}
    out: List[str] = []
    for rule in snap.get("network") or []:
        if not isinstance(rule, dict):
            continue
        engine = rule.get("engine") or ""
        name = rule_license.SOURCE_NAMES.get(rule_license.source_of(rule) or "", rule.get("source") or "")
        label = f"{_NET_TITLES.get(engine, engine)} ({name})"
        if label not in out:
            out.append(label)
    for key in rule_license.SINGLE_DETECTION_ENGINES:
        for rule in rule_license.as_list(snap.get(key)):
            label = _title({**rule, "engine": rule.get("engine") or key})
            if label not in out:
                out.append(label)
    return out


def announce_found(db, found: List[Tuple[str, Dict]], alerts, bundle_over: int, now, soon) -> Tuple[int, int]:
    if not found:
        return 0, 0
    if len(found) > bundle_over:
        ok = alerts.many(found) is not False
        if not ok:
            logger.error(f"공식 룰 발견 묶음 전송 실패 — CVE {len(found)}건의 룰을 저장하지 않는다 (다음 확인 때 다시 알린다)")
        results = [(cve_id, rules, ok) for cve_id, rules in found]
    else:
        results = []
        for cve_id, rules in found:
            ok = alerts.one(cve_id, rules) is not False
            if not ok:
                logger.error(f"{cve_id} 공식 룰 알림 전송 실패 — 찾은 룰을 저장하지 않는다 (다음 확인 때 다시 알린다)")
            results.append((cve_id, rules, ok))
    saved = unsent = 0
    for cve_id, rules, ok in results:
        stamp = now()
        if ok:
            db.upsert_cve({"id": cve_id, "has_official_rules": True, "rules_snapshot": rules,
                           "last_rule_check_at": stamp, "updated_at": stamp})
            saved += 1
        else:
            db.upsert_cve({"id": cve_id, "last_rule_check_at": soon(), "updated_at": stamp})
            unsent += 1
    return saved, unsent



RECENT_DAYS = 30

_NET_META = re.compile(r"\b(metadata|rev|reference|classtype|msg|target)\s*:\s*(\"(?:[^\"\\]|\\.)*\"|[^;]*);", re.I)
_YARA_META = re.compile(r"\bmeta\s*:.*?(?=\bstrings\s*:|\bcondition\s*:)", re.S)
_DATES = re.compile(r"(?:created_at|updated_at)\s+(\d{4})_(\d{2})_(\d{2})"
                    r"|^(?:date|modified|creation_date|modification_date)\s*:\s*['\"]?(\d{4})[-/](\d{2})[-/](\d{2})"
                    r"|\b(?:date|modified|created)\s*=\s*\"(\d{4})[-/](\d{2})[-/](\d{2})", re.M)
_DAY = re.compile(r"(\d{4})-(\d{2})-(\d{2})")
_YARA_NAME = re.compile(r"^\s*(?:private\s+|global\s+)*rule\s+(\w+)", re.M)
_SID = re.compile(r"\bsid\s*:\s*(\d+)")


def detection_rules(snapshot) -> List[Dict]:
    snap = snapshot if isinstance(snapshot, dict) else {}
    out = [r for r in (snap.get("network") or []) if isinstance(r, dict)]
    for key in rule_license.SINGLE_DETECTION_ENGINES:
        out += [r if r.get("engine") else {**r, "engine": key} for r in rule_license.as_list(snap.get(key))]
    return out


def ident(rule: Dict) -> Tuple[str, str]:
    if (rule.get("engine") or "") == "yara":
        url = (rule.get("url") or "").split("#", 1)[0]
        path = re.sub(r"/blob/[^/]+/", "/", url)
        m = _YARA_NAME.search(rule.get("code") or "")
        return "yara", f"{path}#{m.group(1)}" if m else path
    return rule_key(rule)


def _norm(text) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip()


def _block(text: str, key: str) -> str:
    m = re.search(rf"^{key}\s*:.*?(?=^\S|\Z)", text or "", re.M | re.S)
    return _norm(m.group(0)) if m else ""


_CROWDSEC_META = re.compile(r"^(?:description|labels|references)\s*:.*?(?=^\S|\Z)", re.M | re.S)
_YARAL_EVENTS = re.compile(r"^[ \t]*events[ \t]*:", re.M)


def _core(rule: Dict) -> str:
    engine, code = rule.get("engine") or "", rule.get("code") or ""
    if engine in rule_license.NETWORK_ENGINES:
        return _norm(_NET_META.sub("", code))
    if engine == "sigma":
        return _block(code, "logsource") + " | " + _block(code, "detection")
    if engine == "splunk":
        return _block(code, "search")
    if engine == "yara":
        return _norm(_YARA_META.sub("", code))
    if engine in rule_license.CROWDSEC_ENGINES:
        return _norm(_CROWDSEC_META.sub("", code))
    if engine == "sentinel":
        return _block(code, "query")
    if engine == "secops":
        m = _YARAL_EVENTS.search(code)
        return _norm(code[m.start():] if m else code)
    return _norm(code)


def _latest_date(rule: Dict) -> Optional[datetime.date]:
    found = []
    for m in list(_DATES.finditer(rule.get("code") or "")) + list(_DAY.finditer(str(rule.get("date") or ""))):
        parts = [g for g in m.groups() if g]
        try:
            found.append(datetime.date(*map(int, parts[:3])))
        except (TypeError, ValueError):
            continue
    return max(found) if found else None


def _new_enough(rule: Dict, built_at: str) -> bool:
    latest = _latest_date(rule)
    built = _when(built_at)
    if latest is None or built is None:
        return True
    return latest >= built.date() - datetime.timedelta(days=RECENT_DAYS)


_VC_VARIANT = {"snort2": "Snort 2.9", "suricata7": "Suricata 7"}


def _family(rule: Dict) -> Tuple[str, str]:
    source = rule.get("source") or ""
    if source.endswith(" ET Open"):
        return "ET Open", source[:-len(" ET Open")]
    if rule_license.source_of(rule) == "vulncheck-community":
        engine = rule.get("engine") or ""
        return "VulnCheck", _VC_VARIANT.get(engine, engine)
    return source, ""


def _group_key(rule: Dict) -> Tuple[str, ...]:
    if (rule.get("engine") or "") in rule_license.NETWORK_ENGINES:
        m = _SID.search(rule.get("code") or "")
        return ("network", _family(rule)[0], m.group(1) if m else _norm(rule.get("code"))[:80])
    return ident(rule)


def _name(rule: Dict) -> str:
    engine = rule.get("engine") or ""
    if rule.get("title"):
        return str(rule["title"])
    if engine == "yara":
        m = _YARA_NAME.search(rule.get("code") or "")
        if m:
            return m.group(1)
    base = os.path.basename((rule.get("url") or "").split("#", 1)[0])
    return os.path.splitext(base)[0] or engine


_VER_WORD = {"sigma": "modified", "splunk": "version", "crowdsec_appsec": "version", "crowdsec_scenario": "version",
             "sentinel": "version", "secops": "version"}


def _title(rule: Dict) -> str:
    engine = rule.get("engine") or ""
    title = rule_license.ENGINE_TITLES.get(engine, engine)
    return f"VulnCheck {title}" if rule_license.source_of(rule) == "vulncheck-community" else title


def _describe(kind: str, pairs: List[Tuple[Optional[Dict], Dict]]) -> Dict:
    first_new = pairs[0][1]
    engine = first_new.get("engine") or ""
    if engine in rule_license.NETWORK_ENGINES:
        family, _ = _family(first_new)
        m = _SID.search(first_new.get("code") or "")
        label = f"{family} SID {m.group(1)}" if m else family
        by_rev: "OrderedDict[Tuple[str, str], List[str]]" = OrderedDict()
        for old, new in pairs:
            variant = _family(new)[1]
            by_rev.setdefault((version(old) if old else "", version(new)), []).append(variant)
        parts = []
        for (old_v, new_v), variants in by_rev.items():
            rev = f"rev {old_v} → {new_v}" if (kind == "updated" and old_v) else (f"rev {new_v}" if new_v else "")
            names = " · ".join(v for v in variants if v)
            parts.append((rev, names))
        if len(parts) == 1:
            rev, names = parts[0]
            text = " ".join(x for x in (label, rev) if x) + (f" ({names})" if names else "")
        else:
            text = label + " (" + " / ".join(" ".join(x for x in (names, rev) if x) for rev, names in parts) + ")"
        shown = next((new for _old, new in pairs if "Suricata 7" in (new.get("source") or "")), first_new)
    else:
        label = f"{_title(first_new)} {_name(first_new)}" + (" (Splunk 가 제거한 룰)" if rule_license.removed(first_new) else "")
        old = pairs[0][0]
        word = _VER_WORD.get(engine, "")
        old_v, new_v = (version(old) if old else ""), version(first_new)
        if kind == "updated" and word and old_v and new_v and old_v != new_v:
            text = f"{label} {word} {old_v} → {new_v}"
        elif kind == "added" and word and new_v:
            text = f"{label} {word} {new_v}"
        else:
            text = label
        shown = first_new
    if kind == "updated":
        compared = [(old, new) for old, new in pairs if old and old.get("code") and new.get("code")]
        if compared:
            moved = any(_core(old) != _core(new) for old, new in compared)
            text += " — " + ("탐지 조건 바뀜" if moved else "메타데이터만 바뀜")
    head = f"{label} {('rev ' + version(shown)) if version(shown) and engine in rule_license.NETWORK_ENGINES else ''}".strip()
    return {"kind": kind, "label": head, "text": text, "rule": shown}


def changes(old_snapshot, new_rules, built_at: str = "", quiet=frozenset()) -> List[Dict]:
    old = {ident(r): r for r in detection_rules(old_snapshot)}
    groups: "OrderedDict[Tuple, Tuple[str, List]]" = OrderedDict()
    for rule in detection_rules(new_rules):
        if quiet and rule_license.unit_of(rule) in quiet:
            continue
        prev = old.get(ident(rule))
        if prev is None:
            if not (rule.get("code") or rule.get("date")) or not _new_enough(rule, built_at):
                continue
            kind = "added"
        else:
            if not rule.get("code") or not prev.get("code") or _norm(rule["code"]) == _norm(prev["code"]):
                continue
            kind = "updated"
        groups.setdefault((kind,) + _group_key(rule), (kind, []))[1].append((prev, rule))
    found = [_describe(kind, pairs) for kind, pairs in groups.values()]
    return sorted(found, key=lambda c: 0 if c["kind"] == "updated" else 1)


def refresh_known(db, search: Callable[[str], Tuple[Dict, bool]], rows: List[Dict],
                  now: Callable[[], str], soon: Callable[[], str],
                  deadline_ts: Optional[float] = None,
                  clock: Optional[Callable[[], float]] = None,
                  announce=None, bundle_over: int = 10, built_at: str = "", quiet=frozenset(),
                  touch: bool = True) -> int:
    clock = clock or time.time
    done = 0
    pending: List[Tuple[str, Dict, List[Dict]]] = []
    for row in rows:
        if deadline_ts is not None and clock() > deadline_ts:
            logger.warning("⏰ 시간 예산 도달 — 룰 스냅샷 갱신 중단 (남은 CVE 는 다음 실행이 이어받는다)")
            break
        cve_id = row["id"]
        try:
            rules, complete = search(cve_id)
        except Exception as e:
            logger.error(f"{cve_id} 룰 스냅샷 갱신 실패: {e}")
            continue
        stamp = now()
        kept = {"updated_at": stamp} if touch else {}
        if not complete:
            db.upsert_cve({"id": cve_id, "last_rule_check_at": soon(), **kept})
            continue
        if not any(rules.get(k) for k in RULE_KEYS):
            db.upsert_cve({"id": cve_id, "last_rule_check_at": stamp, **kept})
            continue
        found = changes(row.get("rules_snapshot"), rules, built_at, quiet) if announce is not None else []
        if found:
            pending.append((cve_id, rules, found))
            continue
        db.upsert_cve({"id": cve_id, "has_official_rules": True, "rules_snapshot": rules,
                       "last_rule_check_at": stamp, "updated_at": stamp})
        done += 1
    if pending:
        done += _announce(db, pending, announce, bundle_over, now, soon)
    return done


def _announce(db, pending, announce, bundle_over: int, now, soon) -> int:
    if len(pending) > bundle_over:
        ok = announce.many([(cve_id, found) for cve_id, _rules, found in pending]) is not False
        if not ok:
            logger.error(f"탐지 룰 갱신 묶음 전송 실패 — CVE {len(pending)}건의 새 스냅샷을 저장하지 않는다 "
                         f"(다음 확인 때 다시 알린다)")
        results = [(cve_id, rules, ok) for cve_id, rules, _found in pending]
    else:
        results = []
        for cve_id, rules, found in pending:
            ok = announce.one(cve_id, found) is not False
            if not ok:
                logger.error(f"{cve_id} 탐지 룰 갱신 알림 전송 실패 — 새 스냅샷을 저장하지 않는다 (다음 확인 때 다시 알린다)")
            results.append((cve_id, rules, ok))
    saved = 0
    for cve_id, rules, ok in results:
        stamp = now()
        if ok:
            db.upsert_cve({"id": cve_id, "has_official_rules": True, "rules_snapshot": rules,
                           "last_rule_check_at": stamp, "updated_at": stamp})
            saved += 1
        else:
            db.upsert_cve({"id": cve_id, "last_rule_check_at": soon(), "updated_at": stamp})
    return saved
