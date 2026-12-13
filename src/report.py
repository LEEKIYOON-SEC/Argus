import re
from typing import Dict, List, Optional, Tuple

import analysis_check
import lifecycle_facts
import package_index
import risk
import rule_license
from analyzer import Analyzer, facts_of
from logger import logger
from rule_manager import RuleManager
from rule_manager import index_ok as rule_manager_index_ok

_MAX_FIELD = 1200
_MAX_SCENARIO = 2000
_MAX_MITIGATION = 6
_MAX_RULE_LINES = 6


def _clip(value, cap: int = _MAX_FIELD) -> str:
    text = str(value or "").strip()
    return text[:cap] if len(text) > cap else text


def compact(analysis: Optional[Dict]) -> Optional[Dict]:
    if not isinstance(analysis, dict):
        return None
    out = {}
    for key in ("root_cause", "scenario", "impact"):
        value = _clip(analysis.get(key), _MAX_SCENARIO if key == "scenario" else _MAX_FIELD)
        if value and value not in ("-", "정보 없음"):
            out[key] = value
    steps = [_clip(m, analysis_check.MAX_MITIGATION_TEXT) for m in (analysis.get("mitigation") or [])]
    steps = [m for m in steps if m][:_MAX_MITIGATION]
    if steps:
        out["mitigation"] = steps
    exploitation = _clip(analysis.get("exploitation"))
    if exploitation:
        out["exploitation"] = exploitation
    for key, cap in (("exposure", analysis_check.MAX_EXPOSURE), ("detection", analysis_check.MAX_DETECTION)):
        value = analysis.get(key)
        items = [_clip(m, analysis_check.MAX_MITIGATION_TEXT) for m in (value if isinstance(value, list) else [])]
        items = [m for m in items if m][:cap]
        if items:
            out[key] = items
    return out or None


def _first(pattern: str, text, flags=re.MULTILINE) -> str:
    m = re.search(pattern, str(text or ""), flags)
    return m.group(1).strip().strip("'\"") if m else ""


def _tail(url) -> str:
    return str(url or "").rstrip("/").rsplit("/", 1)[-1].split("#")[0]


_NET_SOURCE = rule_license.SOURCE_NAMES
_CROWDSEC_BRIEF = (("crowdsec_appsec", "CrowdSec AppSec (WAF virtual patch)"), ("crowdsec_scenario", "CrowdSec scenario"))


_SIEM_BRIEF = (("sentinel", "Microsoft Sentinel (KQL)"), ("secops", "Google SecOps (YARA-L)"), ("elastic", "Elastic (link only)"))


_SINGLE_NAME = {"sigma": (r"^title:\s*(.+)$",), "yara": (r"^\s*(?:private\s+|global\s+)*rule\s+(\w+)",),
                "splunk": (r"^name:\s*(.+)$",), "sentinel": (r"^name:\s*(.+)$",),
                "secops": (r"^\s*rule_name\s*=\s*\"([^\"]+)\"", r"^\s*rule\s+(\w+)")}
_SINGLE_LABEL = {"sigma": "Sigma", "yara": "YARA", "splunk": "Splunk ESCU", **dict(_CROWDSEC_BRIEF), **dict(_SIEM_BRIEF)}


def _single_line(key: str, rule: Dict) -> str:
    code = rule.get("code")
    patterns = _SINGLE_NAME.get(key, (r"^description:\s*(.+)$", r"^name:\s*(.+)$"))
    name = (next((found for found in (_first(p, code) for p in patterns) if found), "") or str(rule.get("title") or "")
            or _tail(rule.get("url")))
    removed = " (removed from Splunk ESCU)" if rule_license.removed(rule) else ""
    return f"{_SINGLE_LABEL.get(key, key)}: {name}{removed}"


def rules_brief(rules: Optional[Dict]) -> List[str]:
    if not isinstance(rules, dict):
        return []
    out: List[str] = []
    rest: List[str] = []
    for key in ("sigma", "yara", "splunk") + tuple(k for k, _ in _CROWDSEC_BRIEF + _SIEM_BRIEF):
        lines = [_single_line(key, r) for r in rule_license.as_list(rules.get(key))]
        out += lines[:1]
        rest += lines[1:]
    seen = {}
    for net in rules.get("network") or []:
        if not isinstance(net, dict):
            continue
        code = net.get("code") or ""
        sid = _first(r"\bsid\s*:\s*(\d+)", code)
        source = _NET_SOURCE.get(rule_license.source_of(net) or "", "ET Open")
        family = "Snort" if str(net.get("engine") or "").startswith("snort") else "Suricata"
        key = (source, sid or code[:80])
        if key in seen:
            if family not in seen[key]["families"]:
                seen[key]["families"].append(family)
            continue
        seen[key] = {"families": [family], "sid": sid, "msg": _first(r'\bmsg\s*:\s*"([^"]+)"', code), "source": source}
    for v in seen.values():
        name = f"sid {v['sid']}" if v["sid"] else "rule"
        out.append(f"{' · '.join(v['families'])} ({v['source']}) {name}" + (f": {v['msg']}" if v["msg"] else ""))
    out += rest
    nuclei = rules.get("nuclei")
    if isinstance(nuclei, dict):
        out.append(f"nuclei template: {_tail(nuclei.get('url')) or 'available'}")
    return out[:_MAX_RULE_LINES]


def report_state(row: Dict) -> Dict:
    state = row.get('last_alert_state') or {}
    state.setdefault('id', row['id'])
    state.setdefault('cvss', row.get('cvss_score') or 0.0)
    state.setdefault('epss', row.get('epss_score') or 0.0)
    state.setdefault('is_kev', bool(row.get('is_kev')))
    state.setdefault('references', [])
    state.setdefault('description', 'N/A')
    state.setdefault('title', row['id'])
    state.setdefault('title_ko', state.get('title') or row['id'])
    return state


def analysis_inputs(cve_data: Dict) -> Tuple[str, Dict, bool]:
    rules, complete = RuleManager().search_public_only(cve_data['id'])
    fixes = package_index.fixes_for(cve_data['id'])
    facts = facts_of(cve_data, fixes, rules_brief(rules), lifecycle_facts.lines_for(cve_data, fixes))
    return facts, rules, complete


def make_analysis(cve_data: Dict, reason: str) -> Tuple[Optional[Dict], Optional[Dict]]:
    try:
        logger.info(f"AI 분석 시작: {cve_data['id']}")
        table = analysis_check.table()
        if table is None:
            logger.error(f"{cve_data['id']} ATT&CK 표가 없어 분석을 검증할 수 없다 — 만들지 않는다")
            return None, None

        facts, rules, complete = analysis_inputs(cve_data)
        rules_info = None
        if rule_manager_index_ok() and complete:
            has_official = bool(
                rules.get('network')
                or any(rules.get(k) for k in rule_license.SINGLE_ENGINES)
            )
            rules_info = {"has_official": has_official, "rules": rules}

        raw = Analyzer().analyze_cve(cve_data, facts)
        if not raw:
            logger.warning(f"{cve_data['id']} 분석 결과가 비었다 — 저장하지 않는다")
            return None, None
        checked, stats = analysis_check.finalize(raw, cve_data, facts, table)
        analysis = compact(checked)
        if not analysis or "scenario" not in analysis:
            logger.warning(f"{cve_data['id']} 분석에 쓸 만한 공격 단계가 없다 — 저장하지 않는다 "
                           f"({analysis_check.summary(stats)})")
            return None, None
        analysis["rule"] = analysis_check.ANALYSIS_RULE
        analysis["basis"] = analysis_check.basis_of(risk.evaluate(cve_data).triggers)
        logger.info(f"  분석 검증 {cve_data['id']}: {analysis_check.summary(stats)}")
        return analysis, rules_info

    except Exception as e:
        logger.error(f"{cve_data.get('id')} AI 분석 실패: {e}")
        return None, None
