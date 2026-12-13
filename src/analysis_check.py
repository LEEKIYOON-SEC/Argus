import datetime
import json
import os
import re
import threading
from collections import Counter
from typing import Dict, Iterable, List, Optional, Tuple

from logger import logger

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATTACK_PATH = os.path.join(_ROOT, "data", "attack_techniques.json")

ANALYSIS_RULE = 9
EXPLOITATION_TRIGGERS = frozenset({"kev_ransomware", "kev", "vulncheck_kev", "ssvc_active"})
EVIDENCE_TRIGGERS = EXPLOITATION_TRIGGERS | frozenset({"metasploit", "nuclei", "exploitdb"})
MAX_STEPS = 4
MAX_MITIGATION = 5
MAX_MITIGATION_TEXT = 600
MAX_EXPOSURE = 3
MAX_DETECTION = 4
_MAX_STEP_TEXT = 300
_MAX_EXPLOITATION = 300

TACTIC_KO = {
    "reconnaissance": "정찰", "resource-development": "자원 개발", "initial-access": "초기 접근",
    "execution": "실행", "persistence": "지속성", "privilege-escalation": "권한 상승",
    "stealth": "은닉", "defense-impairment": "방어 무력화", "credential-access": "자격 증명 접근",
    "discovery": "탐색", "lateral-movement": "측면 이동", "collection": "수집",
    "command-and-control": "명령 및 제어", "exfiltration": "유출", "impact": "영향",
}
_TACTIC_ALIAS = {
    "defense evasion": ("stealth", "defense-impairment"),
    "방어 회피": ("stealth", "defense-impairment"),
    "방어 우회": ("stealth", "defense-impairment"),
    "c2": ("command-and-control",),
    "command & control": ("command-and-control",),
    "발견": ("discovery",),
    "지속": ("persistence",),
    "최초 접근": ("initial-access",),
    "초기 침투": ("initial-access",),
    "권한 확대": ("privilege-escalation",),
    "자격 증명 탈취": ("credential-access",),
    "데이터 유출": ("exfiltration",),
    "내부 확산": ("lateral-movement",),
    "수평 이동": ("lateral-movement",),
}

_ID = re.compile(r"T\d{4}(?:\.\d{3})?")
_INFERRED = "[추정]"
_SPACES = re.compile(r"\s+")
_URL = re.compile(r"https?://\S+")
_VERSION = re.compile(r"(?<![A-Za-z0-9.])[vV]?\d+(?:\.\d+)+(?:[-+~][0-9A-Za-z.+~]*[0-9A-Za-z])?(?:\.[xX*](?![A-Za-z0-9]))?")
_PLAIN_VERSION = re.compile(r"\d+(?:\.\d+)+")
_VERSION_WORDS = re.compile(r"버전|version|이상|이후|이전|미만|업데이트|업그레이드|패치|release|릴리스", re.IGNORECASE)

_CIA_TRIAD = re.compile(r"기밀성\s*[,·/및와과]*\s*무결성\s*[,·/및와과]*\s*(?:및\s*)?가용성"
                        r"|confidentiality,?\s*integrity,?\s*(?:and\s*)?availability", re.IGNORECASE)
_IMPACT_HINTS = {k: re.compile(v, re.IGNORECASE) for k, v in {
    "T1498": r"서비스\s*거부|dos(?![a-z])|중단|마비|장애|다운(?!로드)|응답\s*불가|과부하|고갈|불능|가용성|트래픽|대역폭|flood|denial",
    "T1499": r"서비스\s*거부|dos(?![a-z])|중단|마비|장애|크래시|충돌|다운(?!로드)|응답\s*불가|과부하|고갈|불능|재부팅|무한\s*루프|가용성|crash|denial|hang",
    "T1565": r"변조|조작|위변조|변경|무결성|바꾸|바꿔|덮어쓰|삽입|tamper|manipulat|modif|alter",
    "T1485": r"삭제|파괴|손상|지우|지워|덮어쓰|destroy|delet|wipe|overwrit",
    "T1486": r"암호화|랜섬|encrypt|ransom",
    "T1496": r"채굴|마이닝|암호화폐|봇넷|컴퓨팅\s*자원|자원을?\s*(?:악용|탈취|도용|무단)|리소스를?\s*(?:악용|탈취|도용|무단)|cryptomin|mining|botnet",
    "T1489": r"중단|중지|정지|종료|멈추|멈춰|멈춤|비활성|장애|방해|stop|disabl|kill",
    "T1529": r"재부팅|재시작|종료|셧다운|리부트|reboot|shutdown|reload",
    "T1490": r"복구|백업|섀도|shadow|backup|recover",
    "T1491": r"변조|디페이스|위변조|외관|콘텐츠|페이지|화면|deface",
    "T1495": r"펌웨어|부팅\s*불가|벽돌|firmware|brick",
    "T1531": r"삭제|제거|잠금|잠그|잠가|잠기|비활성|lock|remov|delet|disabl"
             r"|(?:비밀번호|암호|자격\s*증명|password|credential)[^.]{0,30}?(?:변경|바꾸|바꿔|재설정|chang|reset)",
    "T1561": r"디스크|지우|지워|삭제|파티션|wipe|mbr|disk",
    "T1657": r"금전|금융|결제|송금|자금|financial|payment",
}.items()}
_EN_DUE_DATE = re.compile(r"(?:미국?\s*연방\s*(?:정부\s*)?기관의?\s+)?"
                          r"(?:CISA\s+KEV\s+)?(?:U\.?S\.?\s+)?(?:federal\s+)?remediation\s+due\s+date"
                          r"(\s*\(\s*\d{4}-\d{2}-\d{2}\s*\))?(는|가|를|와|로)?", re.IGNORECASE)
_PARTICLE = {"는": "은", "가": "이", "를": "을", "와": "과", "로": "으로"}
_FEDERAL = re.compile(r"연방")
_FEDERAL_LIST = re.compile(r"미(?:국)?\s*연방\s*(?:정부\s*)?기관(?:의)?\s*(?:(?:취약점\s*)?(?:카탈로그|목록)|대응\s*기한)"
                           r"(?:\s*\(\s*VulnCheck\s*KEV\s*\))?")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")
_CVSS_ONE = (r"(?<![A-Za-z0-9])(?:(?:[CIA]/){1,2}[CIA]|AV|AC|PR|UI|Au|RL|RC|S|C|I|A|E):[A-Z](?![A-Za-z0-9])")
_CVSS_GROUP = _CVSS_ONE + r"(?:\s*(?:/|,|및)\s*" + _CVSS_ONE + r")*"
_CVSS_NAME = r"CVSS(?:[:\s]*v?\d\.\d)?"
_CVSS_NOUN = r"(?:지표|항목|값|기준|조건|점수|기반)"
_CVSS_ANY = re.compile(_CVSS_GROUP)
_CVSS_PAREN = re.compile(r"\s*\(\s*(?:" + _CVSS_NAME + r"\s*[:/]?\s*)?" + _CVSS_GROUP + r"\s*\)")
_CVSS_EXPLAINED = re.compile(_CVSS_GROUP + r"\s*\((?!\s*T\d{4})([^()]*)\)")
_CVSS_AFTER_NAME = re.compile(_CVSS_NAME + r"(?:\s*[:/]\s*|\s+)" + _CVSS_GROUP)
_CVSS_BEFORE_NOUN = re.compile(_CVSS_GROUP + r"(?=\s*" + _CVSS_NOUN + r")")
_CVSS_LEFTOVER = re.compile(r"\s*(?:(?:" + _CVSS_NAME + r"|및|또는|그리고|and|or|예|등|벡터|지표|항목|값|기준|조건|점수|기반)"
                            r"\s*(?:[:/]\s*)?)*")
_JOINER_AT_EDGE = re.compile(r"^(?:및|또는|그리고|and|or)\s+|\s+(?:및|또는|그리고|and|or)$")
_ITEM_SPLIT = re.compile(r"(?<!\d),|,(?!\d)")
_PARENS = re.compile(r"([ \t]*)\(([^()]*)\)")
_LINK = re.compile(r"https?://[^\s()<>]+")
_LINK_MARK = re.compile(r"\x00(\d+)\x00")
SSVC_KO = {"ssvc_exploitation": ("Exploitation", {"active": "악용 진행 중", "poc": "PoC 공개", "none": "악용 확인 안 됨"}),
           "ssvc_automatable": ("Automatable", {"yes": "자동화 가능", "no": "자동화 어려움"}),
           "ssvc_technical_impact": ("Technical Impact", {"total": "기술적 영향 전면", "partial": "기술적 영향 부분"})}
_SSVC_WORDS = {label.lower(): values for label, values in SSVC_KO.values()}
_SSVC_PAIR = re.compile(r"(?<![A-Za-z])(Exploitation|Automatable|Technical Impact)(?:\s*[:=]\s*|(?:이|은|가|는)?\s+)"
                        r"(active|poc|none|yes|no|total|partial)(?![A-Za-z])(으로|로|가|를|는|와)?", re.I)
_SSVC_BARE = re.compile(r"(SSVC[^.\n]{0,15}?)(?<![A-Za-z])active(?![A-Za-z])(으로|로)?(?=\s*(?:상태|판정))")
_SSVC_ACTIVE_KO = re.compile(r"(?<![A-Za-z])active\s*\(악용\s*진행\s*중\)(으로|로|가|를|는|와)?")
_SSVC_GLOSS = re.compile(r"(?:(?<=[가-힣])|(?<=SSVC)|(?<=Exploitation))\s?\((?:active|total|partial)\)")
_DUE_SET_BY = re.compile(r"\s*까지\s*(?:미\s*연방기관\s*)?(?:대응\s*)?기한\s*(?:내에|안에|에\s*맞춰)\s*(?:즉시\s*)?")
_DUE_UNTIL = r"(?:까지|이전까지|전까지|이전에|전에|내에|안에|이내에|이내|이전|전)(?![로가는도의후부])"
_DUE_TAIL = (r"(?:\s*(?:및|또는(?:\s*(?:즉시|가능한\s*(?:한\s*)?(?:가장\s*)?빠른\s*시일\s*(?:내에|안에)|가능한\s*(?:한\s*)?빨리|"
             r"가급적\s*(?:빠르게|빨리|신속히)|최대한\s*(?:빠르게|빨리)))?))?")
_DUE_NAME = r"기한(?:인|은|이)?\s*\(?{d}\)?"
_DUE_OBEY = r"\s*(?:[을를]\s*)?준수(?:(?P<so>하여(?!야)\s*,?\s*)|(?P<verb>(?=[하해함할한합했]))|(?P<obj>\s*[를을]\s*))?"
_DUE_FOLLOW = r"\s*에\s*(?:따라|맞춰|맞추어|맞게|유의하여|유의해)\s*"
_DUE_REFER = r"\s*[을를]\s*참고(?:하여|해)\s*"
_DUE_AMONG = re.compile(r"(?:^|\s)및\s+(?:\S+\s+){0,4}$")
_DUE_URGENT = re.compile(r"(이미 지났(?:으므로|고)) 즉시 (?=(?:매우\s*)?(?:긴급|신속|즉각|시급|빠르|빠른|조속|서둘러|최대한|가능한\s*(?:한\s*)?빨리))")


def _since(s: str, i: int) -> str:
    start = max(s.rfind(". ", 0, i), s.rfind("\n", 0, i)) + 1
    return "고" if "므로" in s[start:i] else "으므로"
_COMPROMISE_WORD = re.compile(r"침해|징후|흔적|IoC|손상\s*여부|이상\s*(?:행위|활동|징후)|"
                              r"비정상적인?\s*(?:로그|계정|프로세스|활동|접근|파일|트래픽|재부팅)|악용\s*(?:여부|시도)", re.I)
_CHECK_WORD = re.compile(r"점검|확인|조사|탐색|검토|모니터링|분석|살펴|감사")
COMPROMISE_CHECK = "노출된 시스템의 로그, 예기치 않은 계정, 파일 또는 프로세스를 점검해 침해 흔적이 있는지 확인한다."
_RULE_ITEM = re.compile(r"탐지\s*(?:룰|규칙)|시그니처|signature|(?<![A-Za-z])(?:Snort|Suricata|Sigma|YARA|Splunk|CrowdSec|SID"
                        r"|Sentinel|SecOps|KQL|EQL)(?![A-Za-z])"
                        r"|(?<![A-Za-z])Elastic\s*(?:Security|SIEM|탐지|룰|규칙|rule)", re.I)
_SID_REF = re.compile(r"(?<![A-Za-z])sid\s*[:#]?\s*(\d{3,})", re.I)
DETECTION_RULES = "위 '탐지 룰' 칸의 공개 탐지 룰을 보안 장비에 등록하고 탐지되는지 확인한다."
_EOL_WORD = re.compile(r"지원(?:이|이\s*이미)?\s*(?:종료|중단|끝난|끝나)|(?<![A-Za-z])EOL(?![A-Za-z])|end[- ]of[- ](?:life|support|service)"
                       r"|단종|수명\s*종료", re.I)
_EOL_FACT = re.compile(r"지원 종료\(EOL|(?<![A-Za-z])EOL(?![A-Za-z])|end[- ]of[- ](?:life|support|service)"
                       r"|no longer (?:supported|maintained|available|developed|updated)|not (?:been )?supported (?:since|by|anymore)"
                       r"|unsupported (?:by|since|when assigned|versions?|products?|releases?)|discontinued|defunct|out of support", re.I)
_LIFECYCLE_EOL = re.compile(r"^- [^\n]+: 지원 종료\(EOL", re.M)
EOL_MIGRATE = "지원이 끝난 판(EOL)은 보안 업데이트가 더 나오지 않으므로, 아직 지원되는 판으로 옮긴다."
_RULES_SECTION = re.compile(r"^\[Public detection rules found\]\n((?:- [^\n]*\n?)+)", re.M)

_table: Optional[Dict] = None
_lock = threading.Lock()


class AttackTable:

    def __init__(self, data: Dict):
        self.version = str(data.get("version") or "")
        self.tactics: Dict[str, str] = dict(data.get("tactics") or {})
        self.techniques: Dict[str, Dict] = dict(data.get("techniques") or {})
        self.replaced: Dict[str, str] = dict(data.get("replaced") or {})
        self.retired = frozenset(data.get("retired") or [])
        self._by_name = {name.lower(): short for short, name in self.tactics.items()}

    def display_name(self, tid: str) -> str:
        name = self.techniques[tid]["name"]
        parent = tid.split(".")[0]
        if parent != tid and parent in self.techniques:
            return f"{self.techniques[parent]['name']}: {name}"
        return name

    def tactic_of(self, label: str) -> Tuple[str, ...]:
        text = _SPACES.sub(" ", str(label or "").replace("*", "").replace("_", " ")).strip()
        if not text:
            return ()
        found = self._one(text)
        if found:
            return found
        inner = re.findall(r"\(([^()]+)\)", text)
        outer = re.sub(r"\([^()]*\)", " ", text).strip()
        for part in inner + [outer]:
            found = self._one(part.strip())
            if found:
                return found
        return ()

    def _one(self, text: str) -> Tuple[str, ...]:
        low = text.lower().strip(" .:-–")
        if low in self._by_name:
            return (self._by_name[low],)
        if low.replace(" ", "-") in self.tactics:
            return (low.replace(" ", "-"),)
        if low in _TACTIC_ALIAS:
            return tuple(t for t in _TACTIC_ALIAS[low] if t in self.tactics)
        flat = low.replace(" ", "")
        for short, ko in TACTIC_KO.items():
            if ko.replace(" ", "") == flat and short in self.tactics:
                return (short,)
        for alias, shorts in _TACTIC_ALIAS.items():
            if alias.replace(" ", "") == flat:
                return tuple(t for t in shorts if t in self.tactics)
        return ()


def table() -> Optional[AttackTable]:
    global _table
    if _table is not None:
        return _table
    with _lock:
        if _table is None:
            try:
                with open(ATTACK_PATH, encoding="utf-8") as f:
                    data = json.load(f)
                t = AttackTable(data)
                if not t.techniques or not t.tactics:
                    raise ValueError("기법 · 전술이 비었다")
                _table = t
            except (OSError, ValueError) as e:
                logger.error(f"ATT&CK 표를 읽지 못했다({ATTACK_PATH}): {e}")
                return None
    return _table


def tactic_label(t: AttackTable, shorts: Iterable[str]) -> str:
    shorts = [s for s in shorts if s in t.tactics]
    return " · ".join(f"{TACTIC_KO.get(s, s)}({t.tactics[s]})" for s in shorts)


def _clean(value, cap: int = 600) -> str:
    text = _SPACES.sub(" ", str(value or "")).strip()
    return text[:cap].rstrip() if len(text) > cap else text


def check_steps(steps, t: AttackTable, stats: Counter) -> List[Dict]:
    out: List[Dict] = []
    for step in steps if isinstance(steps, list) else []:
        if len(out) >= MAX_STEPS:
            stats["단계 넘침"] += 1
            continue
        if not isinstance(step, dict):
            stats["단계 깨짐"] += 1
            continue
        text = _clean(step.get("description"), _MAX_STEP_TEXT)
        fixed = korean_terms(text)
        if fixed != text:
            stats["영어 문구 바꿈"] += 1
            text = fixed
        inferred = bool(step.get("inferred")) or _INFERRED in text
        text = _clean(text.replace(_INFERRED, " ")).rstrip(" .")
        if not text:
            stats["단계 깨짐"] += 1
            continue
        raw_tactic = _clean(step.get("tactic"), 60)
        tactics = t.tactic_of(raw_tactic)
        tid = _resolve(step.get("technique"), t, stats)
        if tid and not tactics:
            stats["지움: 모르는 전술"] += 1
            tid = ""
        elif tid and not set(t.techniques[tid]["tactics"]) & set(tactics):
            stats["지움: 전술 어긋남"] += 1
            tid = ""
        elif tid and "impact" in tactics and "impact" in t.techniques[tid]["tactics"] and not impact_fits(tid, text):
            stats["지움: 설명과 안 맞는 영향 기법"] += 1
            tid = ""
        if tid:
            stats["기법"] += 1
            given = _clean(step.get("technique_name"), 120).lower()
            if given and given not in (t.techniques[tid]["name"].lower(), t.display_name(tid).lower()):
                stats["이름 고침"] += 1
            tactics = tuple(s for s in tactics if s in t.techniques[tid]["tactics"])
        label = tactic_label(t, tactics) or raw_tactic
        if not label:
            stats["단계 깨짐"] += 1
            continue
        out.append({"label": label, "text": text, "technique": tid, "inferred": inferred})
    stats["단계"] += len(out)
    return out


def impact_fits(tid: str, text: str) -> bool:
    hint = _IMPACT_HINTS.get(tid.split(".")[0])
    return hint is None or bool(hint.search(_CIA_TRIAD.sub(" ", text)))


def no_federal(text: str, state: Dict) -> str:
    if state.get("is_kev") or not _FEDERAL.search(text):
        return text
    kept = []
    for sentence in _SENTENCE_END.split(text):
        if _FEDERAL.search(sentence):
            if state.get("is_vulncheck_kev") and not _DATE.search(sentence):
                sentence = _FEDERAL_LIST.sub("VulnCheck KEV", sentence)
            if _FEDERAL.search(sentence):
                continue
        kept.append(sentence)
    return " ".join(kept).strip()


def no_cvss_codes(text: str) -> str:
    if not _CVSS_ANY.search(text):
        return text
    if "\n" in text:
        return "\n".join(no_cvss_codes(line) for line in text.split("\n"))
    links: List[str] = []

    def hold(m):
        link = m.group(0).rstrip(".,;:!?")
        links.append(link)
        return f"\x00{len(links) - 1}\x00" + m.group(0)[len(link):]

    held = _LINK.sub(hold, text)
    if not _CVSS_ANY.search(held):
        return text
    held = _CVSS_PAREN.sub("", held)
    held = _CVSS_EXPLAINED.sub(lambda m: m.group(1), held)

    def inside(m):
        body = m.group(2)
        if not _CVSS_ANY.search(body):
            return m.group(0)
        kept = []
        for item in _ITEM_SPLIT.split(body):
            if _CVSS_ANY.search(item):
                item = _CVSS_BEFORE_NOUN.sub("CVSS", _CVSS_AFTER_NAME.sub("CVSS", item))
                item = re.sub(r"\s{2,}", " ", _CVSS_ANY.sub("", item)).strip(" ,/:;")
                item = _JOINER_AT_EDGE.sub("", item)
                if _CVSS_LEFTOVER.fullmatch(item):
                    continue
            if item.strip():
                kept.append(item.strip())
        return f"{m.group(1)}({', '.join(kept)})" if kept else ""

    held = _PARENS.sub(inside, held)
    held = _CVSS_AFTER_NAME.sub("CVSS", held)
    held = _CVSS_BEFORE_NOUN.sub("CVSS", held)
    held = re.sub(r"CVSS\s+CVSS", "CVSS", held)
    held = re.sub(r"[ \t]{2,}", " ", held)
    out = _LINK_MARK.sub(lambda m: links[int(m.group(1))], held)
    return out.strip(" \t") if out != text else text


def korean_terms(text: str) -> str:
    return _EN_DUE_DATE.sub(lambda m: "미 연방기관 대응 기한" + (m.group(1) or "") + _PARTICLE.get(m.group(2) or "", ""), text)


def _josa(word: str, particle: str) -> str:
    if not particle:
        return ""
    last = word[-1:]
    if not ("가" <= last <= "힣"):
        return particle
    jong = (ord(last) - 0xAC00) % 28
    if particle in ("로", "으로"):
        return "로" if jong in (0, 8) else "으로"
    no, yes = {"가": ("가", "이"), "를": ("를", "을"), "는": ("는", "은"), "와": ("와", "과")}.get(particle, (particle, particle))
    return yes if jong else no


def no_ssvc_english(text: str) -> str:
    if not re.search(r"active|Exploitation|Automatable|Technical Impact|\((?:total|partial)\)", text, re.I):
        return text

    def pair(m):
        word = _SSVC_WORDS[re.sub(r"\s+", " ", m.group(1)).lower()].get(m.group(2).lower())
        return word + _josa(word, m.group(3) or "") if word else m.group(0)

    text = _SSVC_ACTIVE_KO.sub(lambda m: "악용 진행 중" + _josa("악용 진행 중", m.group(1) or ""), text)
    text = _SSVC_PAIR.sub(pair, text)
    text = re.sub(r"SSVC\s+Exploitation\s+판정", "SSVC 판정", text)
    text = _SSVC_BARE.sub(lambda m: m.group(1) + "악용 진행 중" + _josa("악용 진행 중", m.group(2) or ""), text)
    text = text.replace("악용 진행 중 (악용 진행 중)", "악용 진행 중")
    text = _SSVC_GLOSS.sub("", text)
    return re.sub(r"SSVC\s+Exploitation(?![A-Za-z]|\s*[:=(])", "SSVC", text)


def past_due(text: str, due, today) -> str:
    due = str(due or "").strip()
    if not due or not today or due >= str(today) or due not in text:
        return text
    d = re.escape(due)
    name = _DUE_NAME.format(d=d)

    def as_past(label):
        def sub(m):
            nxt = m.string[m.end():m.end() + 1]
            if not nxt or nxt in ".,)]·;":
                return f"{label}({due})이 이미 지났다"
            return f"{label}({due})이 이미 지났{_since(m.string, m.start())} 즉시 "
        return sub

    def obey(m):
        since = f"기한({due})이 이미 지났{_since(m.string, m.start())} 즉시 "
        if m.group("so") is not None:
            return since
        if m.group("verb") is not None:
            return since + "조치"
        if m.group("obj") is not None:
            return since + "조치를 "
        nxt = m.string[m.end():m.end() + 1]
        return f"기한({due})이 이미 지났다" if not nxt or nxt in ".,)]·;" else m.group(0)

    def refer(m):
        if _DUE_AMONG.search(m.string[max(0, m.start() - 40):m.start()]):
            return m.group(0)
        return as_past("기한")(m)

    text = re.sub(name + r"\s*" + _DUE_UNTIL + _DUE_TAIL + r"\s*(?:즉시\s*)?", as_past("기한"), text)
    text = re.sub(r"(?<![(\d-])" + d + _DUE_SET_BY.pattern, as_past("미 연방기관 대응 기한"), text)
    text = re.sub(r"(?<![(\d-])" + d + r"\s*" + _DUE_UNTIL + r"(?![^.\n]{0,15}기한)" + _DUE_TAIL + r"\s*(?:즉시\s*)?",
                  as_past("미 연방기관 대응 기한"), text)
    text = re.sub(name + _DUE_OBEY, obey, text)
    text = re.sub(name + _DUE_FOLLOW, as_past("기한"), text)
    text = re.sub(name + _DUE_REFER, refer, text)
    text = re.sub(r"(?<![(\d-])" + d + r"의\s*(?:미\s*연방기관\s*)?(?:대응\s*)?기한\s*[을를]\s*참고(?:하여|해)\s*",
                  as_past("미 연방기관 대응 기한"), text)
    text = re.sub(r"기한(?:은|이)\s*\(?" + d + r"\)?\s*이므로\s*", as_past("기한"), text)
    text = text.replace("이미 지났으므로 즉시 부터 ", "이미 지났으므로 즉시 ")
    return _DUE_URGENT.sub(r"\1 ", text)


def is_compromise_check(item: str) -> bool:
    return bool(_COMPROMISE_WORD.search(item) and _CHECK_WORD.search(item))


def tidy_text(text: str, state: Dict, today, stats: Counter) -> str:
    rules = (("영어 문구 바꿈", korean_terms),
             ("미 연방기관 표현 고침(CISA KEV 아님)", lambda x: no_federal(x, state)),
             ("CVSS 약어 지움", no_cvss_codes),
             ("SSVC 영어 값 바꿈", no_ssvc_english),
             ("지난 KEV 기한 고침", lambda x: past_due(x, state.get("kev_due_date"), today)))
    for name, rule in rules:
        fixed = rule(text)
        if fixed != text:
            stats[name] += 1
            text = fixed
    return text


_LINE_HEAD = re.compile(r"^(\*\*[^*\n]+\*\*\s*[–-]\s*)(.*)$")
_LINE_TAIL = re.compile(r"^(.*?)((?: \(T\d{4}(?:\.\d{3})?: [^()\n]*\))?\.?(?: \[추정\])?)$")
_EXPLOITATION_HEAD = "**실제 악용**"


def _as_sentence(text: str) -> str:
    text = text.strip().rstrip(" .")
    return f"{text}." if text else ""


def _exploitation_out_of_scenario(out: Dict, stats: Counter) -> None:
    scenario = out.get("scenario")
    if out.get("exploitation") or not isinstance(scenario, str) or _EXPLOITATION_HEAD not in scenario:
        return
    lines = scenario.split("\n")
    for i, line in enumerate(lines):
        m = _LINE_HEAD.match(line)
        if m and m.group(1).startswith(_EXPLOITATION_HEAD):
            del lines[i]
            out["scenario"] = "\n".join(lines)
            out["exploitation"] = m.group(2).strip()
            stats["악용 줄 칸으로 옮김"] += 1
            return


def tidy_stored(analysis: Dict, state: Dict, today) -> Tuple[Dict, Counter]:
    stats: Counter = Counter()
    out = dict(analysis)
    _exploitation_out_of_scenario(out, stats)
    for key in ("root_cause", "impact"):
        if isinstance(out.get(key), str) and out[key]:
            out[key] = tidy_text(out[key], state, today, stats)
    if isinstance(out.get("exploitation"), str):
        fixed = tidy_text(out["exploitation"], state, today, stats) if out["exploitation"] else ""
        if not fixed.strip(" ."):
            fixed = _as_sentence(exploitation_fallback(state)) if exploitation_evidence(state) else ""
        if fixed:
            out["exploitation"] = fixed
        else:
            del out["exploitation"]
    for key in ("mitigation", "exposure", "detection"):
        if isinstance(out.get(key), list):
            items = [tidy_text(m, state, today, stats) if isinstance(m, str) else m for m in out[key]]
            out[key] = [m for m in items if m]
    if isinstance(out.get("scenario"), str) and out["scenario"]:
        lines = []
        for line in out["scenario"].split("\n"):
            head_m = _LINE_HEAD.match(line)
            if not head_m:
                fixed = tidy_text(line, state, today, stats) if line.strip() else line
                if fixed.strip() or not line.strip():
                    lines.append(fixed)
                continue
            head, rest = head_m.groups()
            body, tail = _LINE_TAIL.match(rest).groups()
            fixed = tidy_text(body, state, today, stats)
            if fixed != body:
                fixed = fixed.rstrip(" .")
                if fixed and body.rstrip().endswith("."):
                    fixed += "."
            if not fixed:
                continue
            lines.append(f"{head}{fixed}{tail}")
        out["scenario"] = "\n".join(lines)
    return (out if stats else analysis), stats


def _resolve(raw, t: AttackTable, stats: Counter) -> str:
    m = _ID.search(str(raw or "").upper())
    if not m:
        return ""
    tid = m.group(0)
    if tid in t.techniques:
        return tid
    if tid in t.replaced and t.replaced[tid] in t.techniques:
        stats["대체 번호로"] += 1
        return t.replaced[tid]
    stats["지움: 폐기 번호" if tid in t.retired else "지움: 없는 번호"] += 1
    return ""


def compose_scenario(steps: List[Dict], t: AttackTable) -> str:
    lines = ["MITRE ATT&CK 기반 공격 흐름:"]
    for s in steps:
        tail = f" ({s['technique']}: {t.display_name(s['technique'])})" if s["technique"] else ""
        mark = f" {_INFERRED}" if s["inferred"] else ""
        lines.append(f"**{s['label']}** – {s['text']}{tail}.{mark}")
    return "\n".join(lines)


def _versions(text: str) -> List[str]:
    plain = _URL.sub(" ", text)
    found = []
    for m in _VERSION.finditer(plain):
        token = m.group(0)
        after = plain[m.end():m.end() + 1]
        if after == "%":
            continue
        core = token.lstrip("vV")
        dotted = core.split("-")[0].split("+")[0].split("~")[0]
        if dotted.count(".") >= 2 or token[:1] in "vV":
            found.append(core)
            continue
        near = plain[max(0, m.start() - 12):m.end() + 12]
        if _VERSION_WORDS.search(near) and not re.search(r"CVSS|EPSS", near, re.IGNORECASE):
            found.append(core)
    return found


def _mentions(known: str, version: str) -> bool:
    if version[-2:] in (".x", ".*"):
        return re.search(rf"(?<![0-9.]){re.escape(version[:-2])}\.(?:[0-9]|x|\*)", known) is not None
    if re.search(rf"(?<![0-9.]){re.escape(version)}(?![0-9]|\.[0-9])", known):
        return True
    ends = [p for p in re.split(r"[~-]", version) if _PLAIN_VERSION.fullmatch(p)]
    return len(ends) >= 2 and all(_mentions(known, p) for p in ends)


def shorten(text: str, cap: int) -> str:
    if len(text) <= cap:
        return text
    head = text[:cap - 1]
    space = head.rfind(" ")
    if space > cap // 2:
        head = head[:space]
    return head.rstrip(" ,·;:(/") + "…"


def check_items(items, facts: str, stats: Counter, name: str = "대응 방안", limit: int = MAX_MITIGATION) -> List[str]:
    known = facts.lower()
    out: List[str] = []
    for item in items if isinstance(items, list) else []:
        full = _SPACES.sub(" ", str(item or "")).strip()
        if not full:
            continue
        text = shorten(full, MAX_MITIGATION_TEXT)
        if text in out:
            continue
        missing = [v for v in _versions(full) if not _mentions(known, v.lower())]
        if missing:
            stats[f"{name} 지움(없는 버전)"] += 1
            logger.debug(f"  {name}에서 뺌 — 입력에 없는 버전 {missing}: {full[:80]}")
            continue
        if text != full:
            stats[f"{name} 줄임"] += 1
        out.append(text)
    if len(out) > limit:
        stats[f"{name} 넘침"] += len(out) - limit
        out = out[:limit]
    return out


def check_mitigation(items, facts: str, stats: Counter) -> List[str]:
    return check_items(items, facts, stats, "대응 방안", MAX_MITIGATION)


def is_rule_item(item: str) -> bool:
    return bool(_RULE_ITEM.search(item))


def has_rules(facts: str) -> bool:
    m = _RULES_SECTION.search(facts)
    return bool(m) and any(not line[2:].lower().startswith("nuclei") for line in m.group(1).splitlines() if line.strip())


def eol_supported(facts: str) -> bool:
    return bool(_EOL_FACT.search(facts))


def lifecycle_eol(facts: str) -> bool:
    return bool(_LIFECYCLE_EOL.search(facts))


def _without_unfounded_eol(items: List[str], facts: str, stats: Counter, name: str) -> List[str]:
    if eol_supported(facts):
        return items
    kept = [i for i in items if not _EOL_WORD.search(i)]
    if len(kept) != len(items):
        stats[f"{name} 지움(근거 없는 지원 종료)"] += len(items) - len(kept)
    return kept


def _without_unknown_sids(items: List[str], facts: str, stats: Counter) -> List[str]:
    kept = []
    for item in items:
        if any(sid not in facts for sid in _SID_REF.findall(item)):
            stats["탐지 방법 지움(없는 SID)"] += 1
            continue
        kept.append(item)
    return kept


def _as_items(value) -> list:
    if isinstance(value, list):
        return value
    return [value] if isinstance(value, str) and value.strip() else []


def exploitation_evidence(state: Dict) -> bool:
    return bool(state.get("is_kev") or state.get("is_vulncheck_kev") or state.get("ssvc_exploitation") == "active")


def exploitation_fallback(state: Dict) -> str:
    parts = []
    if state.get("is_kev"):
        due = str(state.get("kev_due_date") or "").strip()
        part = "CISA KEV 등재" + (f"(미 연방기관 대응 기한 {due})" if due else "")
        if state.get("is_kev_ransomware"):
            part += " · 랜섬웨어 캠페인 사용 확인"
        parts.append(part)
    if state.get("is_vulncheck_kev"):
        parts.append("VulnCheck KEV 등재")
    if state.get("ssvc_exploitation") == "active":
        parts.append("CISA SSVC 악용 진행 중 판정")
    return " · ".join(parts)


def _today() -> str:
    return datetime.datetime.now(datetime.timezone.utc).date().isoformat()


def finalize(raw: Dict, state: Dict, facts: str, t: AttackTable,
             today: Optional[str] = None) -> Tuple[Optional[Dict], Counter]:
    stats: Counter = Counter()
    today = today or _today()

    def tidy(text: str) -> str:
        return tidy_text(text, state, today, stats)

    steps = check_steps(raw.get("attack_steps"), t, stats)
    for s in steps:
        s["text"] = tidy(s["text"]).rstrip(" .")
    steps = [s for s in steps if s["text"]]
    if not steps:
        stats["단계 없음"] += 1
        return None, stats

    exploitation = ""
    if exploitation_evidence(state):
        exploitation = _as_sentence(tidy(_clean(_clean(raw.get("exploitation"), _MAX_EXPLOITATION).replace(_INFERRED, " "))))
        if not exploitation:
            stats["악용 현황 채움"] += 1
            exploitation = _as_sentence(exploitation_fallback(state))
    elif _clean(raw.get("exploitation")):
        stats["악용 현황 뺌(근거 없음)"] += 1
    mitigation = [m for m in (tidy(m) for m in check_mitigation(raw.get("mitigation"), facts, stats)) if m]
    detection = [d for d in (tidy(d) for d in check_items(_as_items(raw.get("detection")), facts, stats,
                                                         "탐지 방법", MAX_DETECTION)) if d]
    exposure = [e for e in (tidy(e) for e in check_items(_as_items(raw.get("exposure")), facts, stats,
                                                        "노출 확인", MAX_EXPOSURE)) if e]
    moved = [m for m in mitigation if is_rule_item(m)]
    if moved:
        stats["탐지 룰 항목 옮김"] += len(moved)
        mitigation = [m for m in mitigation if not is_rule_item(m)]
        detection += [m for m in moved if m not in detection]
    detection = _without_unknown_sids(detection, facts, stats)
    mitigation = _without_unfounded_eol(mitigation, facts, stats, "대응 방안")
    exposure = _without_unfounded_eol(exposure, facts, stats, "노출 확인")
    detection = _without_unfounded_eol(detection, facts, stats, "탐지 방법")
    if exploitation_evidence(state) and not any(is_compromise_check(m) for m in mitigation) \
            and len(mitigation) < MAX_MITIGATION:
        stats["침해 점검 항목 채움"] += 1
        mitigation.append(COMPROMISE_CHECK)
    if lifecycle_eol(facts) and not any(_EOL_WORD.search(m) for m in mitigation) and len(mitigation) < MAX_MITIGATION:
        stats["EOL 항목 채움"] += 1
        mitigation.append(EOL_MIGRATE)
    if has_rules(facts) and not any(is_rule_item(d) for d in detection):
        stats["탐지 룰 항목 채움"] += 1
        detection.insert(0, DETECTION_RULES)
    if len(detection) > MAX_DETECTION:
        stats["탐지 방법 넘침"] += len(detection) - MAX_DETECTION
        detection = detection[:MAX_DETECTION]
    analysis = {
        "root_cause": tidy(_clean(raw.get("root_cause"), 1200)),
        "scenario": compose_scenario(steps, t),
        "impact": tidy(_clean(raw.get("impact"), 1200)),
        "mitigation": [m for m in mitigation if m],
    }
    for key, value in (("exploitation", exploitation), ("exposure", exposure), ("detection", detection)):
        if value:
            analysis[key] = value
    return analysis, stats


def basis_of(triggers: Iterable[str]) -> List[str]:
    return sorted(set(triggers) & EVIDENCE_TRIGGERS)


def is_outdated(analysis, triggers: Iterable[str], new_triggers: Iterable[str]) -> bool:
    if not isinstance(analysis, dict):
        return False
    basis = analysis.get("basis")
    if isinstance(basis, list):
        return bool((set(triggers) & EVIDENCE_TRIGGERS) - set(basis))
    return bool(set(new_triggers) & EVIDENCE_TRIGGERS)


def summary(stats: Counter) -> str:
    keys = [k for k in stats if k not in ("단계", "기법")]
    head = f"단계 {stats['단계']} · 기법 {stats['기법']}"
    return head + (" · " + " · ".join(f"{k} {stats[k]}" for k in sorted(keys)) if keys else "")
