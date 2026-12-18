import json
import os
import re
from typing import Dict, Optional, Tuple

from fields import meaningful

TITLE_RULE = 1

_HANGUL = re.compile(r"[가-힣]")
_LATIN = re.compile(r"[A-Za-z]")
_CVE_ONLY = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def has_hangul(text) -> bool:
    return bool(_HANGUL.search(str(text or "")))


def looks_english(text) -> bool:
    t = str(text or "").strip()
    if not t or t in ("N/A", "-") or has_hangul(t):
        return False
    return len(_LATIN.findall(t)) >= 8


def is_cve_id_only(text) -> bool:
    return bool(_CVE_ONLY.match(str(text or "").strip()))


def shown_title(state: Dict) -> str:
    return str(state.get("title_ko") or state.get("title") or "").strip()


def shown_desc(state: Dict) -> str:
    return str(state.get("desc_ko") or state.get("description") or "").strip()


def title_key(state: Dict) -> str:
    return str(state.get("title") or shown_title(state))


def rule_of(state: Dict) -> int:
    try:
        return int(state.get("ko_rule") or 0)
    except (TypeError, ValueError):
        return 0


def needs_title(state: Dict) -> bool:
    t = shown_title(state)
    if has_hangul(t):
        return False
    if is_cve_id_only(t) or not meaningful(t):
        return bool(meaningful(state.get("description")) or meaningful(state.get("desc_ko")))
    return True


def needs_desc(state: Dict) -> bool:
    return looks_english(shown_desc(state))


def wants(state: Dict) -> bool:
    return needs_title(state) or needs_desc(state)


def tried(state: Dict) -> bool:
    mark = state.get("ko_tried")
    return bool(mark) and rule_of(state) >= TITLE_RULE and mark == title_key(state)


GENERIC_SUFFIX = "취약점"
PRODUCT_WORDS = (
    "확장 프로그램", "구성 요소", "플러그인", "테마", "모듈", "커널", "드라이버", "서버", "클라이언트",
    "라이브러리", "펌웨어", "확장", "애플리케이션", "소프트웨어", "제품", "시스템", "장치", "라우터", "카메라",
    "컴포넌트", "패키지", "서비스", "프레임워크", "버전", "이전", "보안", "다수", "여러", "관련", "에서", "및", "의",
)
_EN_TYPE = re.compile(
    r"(?i)(?<![a-z])("
    r"xss|csrf|xsrf|ssrf|xxe|sqli|rce|lfi|rfi|idor|dos|ddos|redos|uaf|oob|crlf|ssti|toctou|mitm|"
    r"injection|overflow|underflow|over-?read|traversal|bypass|disclosure|leak|leakage|escalation|elevation|"
    r"execution|deseriali[sz]ation|redirect|redirection|use[- ]after[- ]free|null pointer|dereference|"
    r"race condition|spoofing|clickjacking|smuggling|forgery|cross[- ]site|scripting|denial|"
    r"out[- ]of[- ]bounds|double[- ]free|format string|hard-?coded|cleartext|plaintext|memory corruption|"
    r"type confusion|buffer|uninitiali[sz]ed|insecure|improper|incorrect|unauthenticated|unauthori[sz]ed|"
    r"arbitrary|privileges?|takeover|hijack|hijacking|poisoning|tampering|enumeration|brute[- ]force|"
    r"side[- ]channel|infinite loop|exhaustion|uncontrolled|prototype pollution|zip slip|file inclusion|"
    r"mass assignment|exposure|crash|deadlock|access control|weak|misconfiguration|fixation|symlink|"
    r"external entity|padding oracle|sandbox escape|container escape|"
    r"unquoted|broken authentication|missing authori[sz]ation|missing authentication|assertion failure|"
    r"reachable assertion|write[- ]what[- ]where|file read|file write|shell upload|invalid pointer|"
    r"backdoor|credential reflection"
    r")(?![a-z])")


def _title_core(title) -> Optional[str]:
    t = str(title or "").strip()
    if not t.endswith(GENERIC_SUFFIX):
        return None
    core = t[:-len(GENERIC_SUFFIX)]
    for word in PRODUCT_WORDS:
        core = core.replace(word, "")
    return core


def is_generic_title(title) -> bool:
    core = _title_core(title)
    return core is not None and not has_hangul(core) and not _EN_TYPE.search(core)


def title_work(state: Dict) -> str:
    if needs_title(state):
        return "translate"
    if rule_of(state) < TITLE_RULE and is_generic_title(state.get("title_ko")):
        return "regen"
    return ""


_JS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "js")
_RANK = {"V": 0, "B": 1, "M": 2, "C": 3, "P": 4}
_WORST = 5
_cwe_cache: Optional[Tuple[Dict[str, str], Dict[str, str], Dict[str, int]]] = None


def _cwe_tables() -> Tuple[Dict[str, str], Dict[str, str], Dict[str, int]]:
    global _cwe_cache
    if _cwe_cache is not None:
        return _cwe_cache
    gloss: Dict[str, str] = {}
    official: Dict[str, str] = {}
    rank: Dict[str, int] = {}
    try:
        with open(os.path.join(_JS_DIR, "cwe.js"), encoding="utf-8") as f:
            for m in re.finditer(r"'(CWE-\d+)':\s*\['((?:[^'\\]|\\.)*)'", f.read()):
                gloss[m.group(1)] = m.group(2).replace("\\'", "'")
    except OSError:
        pass
    try:
        with open(os.path.join(_JS_DIR, "cwe-data.js"), encoding="utf-8") as f:
            m = re.search(r"^\s*const data = (\{.*\});\s*$", f.read(), re.MULTILINE)
        data = json.loads(m.group(1)) if m else {}
        for num, value in (data.get("w") or {}).items():
            level, _, name = str(value).partition("|")
            official[f"CWE-{num}"] = name
            rank[f"CWE-{num}"] = _RANK.get(level, _WORST)
        for num, name in (data.get("c") or {}).items():
            official.setdefault(f"CWE-{num}", str(name))
    except (OSError, ValueError, AttributeError):
        pass
    _cwe_cache = (gloss, official, rank)
    return _cwe_cache


def cwe_official(cwe_id: str) -> str:
    return _cwe_tables()[1].get(cwe_id, "")


def cwe_label(cwe_id: str) -> str:
    gloss, official, _ = _cwe_tables()
    if cwe_id in gloss:
        return gloss[cwe_id]
    en = official.get(cwe_id, "")
    if not en or en.upper().startswith("DEPRECATED:"):
        return ""
    alias = re.search(r"\('([^']+)'\)\s*$", en)
    if alias:
        return alias.group(1)
    if en.startswith("Path Traversal:"):
        return "Path Traversal"
    return en if len(en) <= 80 else ""


def cwe_hint(cwes, limit: int = 2) -> str:
    ids = []
    for value in cwes if isinstance(cwes, list) else []:
        m = re.match(r"^CWE-(\d+)$", str(value or "").strip(), re.IGNORECASE)
        if m and f"CWE-{int(m.group(1))}" not in ids:
            ids.append(f"CWE-{int(m.group(1))}")
    _, _, rank = _cwe_tables()
    ids.sort(key=lambda i: rank.get(i, _WORST))
    parts = []
    for cwe_id in ids[:limit]:
        label = cwe_label(cwe_id)
        parts.append(f"{cwe_id} {label}" if label else cwe_id)
    return ", ".join(parts)


def product_of(state: Dict) -> str:
    for a in state.get("affected") or []:
        if not isinstance(a, dict):
            continue
        product = meaningful(a.get("product"))
        if not product:
            continue
        vendor = meaningful(a.get("vendor"))
        if vendor and vendor.split()[0].lower() not in product.lower():
            return f"{vendor} {product}"
        return product
    return ""


_TRAILING_WORDS = ("보안", "다수", "여러", "관련")


def product_part(title) -> str:
    t = _one_line(title)
    if not t.endswith(GENERIC_SUFFIX):
        return ""
    core = t[:-len(GENERIC_SUFFIX)].strip()
    while core:
        if core.endswith("의"):
            core = core[:-1].rstrip()
            continue
        head, _, last = core.rpartition(" ")
        if head and last in _TRAILING_WORDS:
            core = head.rstrip()
            continue
        break
    return core


def lead_names(state: Dict, base: str) -> list:
    names = {base}
    for a in (state.get("affected") or [])[:3]:
        if not isinstance(a, dict):
            continue
        product = meaningful(a.get("product"))
        vendor = meaningful(a.get("vendor"))
        if product:
            names.add(product)
            if vendor:
                names.add(f"{vendor} {product}")
    names.add(product_of(state))
    return sorted((_one_line(n) for n in names if _one_line(n)), key=lambda n: (-len(n), n))


def make_item(cve_id: str, state: Dict) -> Dict:
    work = title_work(state)
    title = str(state.get("title") or "").strip()
    item = {
        "id": cve_id,
        "key": title_key(state),
        "title": title if meaningful(title) and not is_cve_id_only(title) else "",
        "description": str(state.get("description") or state.get("desc_ko") or "").strip(),
        "product": product_of(state),
        "cwe": cwe_hint(state.get("cwe")),
        "need_title": bool(work),
        "regen": work == "regen",
        "need_desc": needs_desc(state),
    }
    if work == "regen":
        base = product_part(state.get("title_ko"))
        if base:
            item.update(base=base, title_ko=_one_line(state.get("title_ko")), names=lead_names(state, base))
    return item


def asks_type(item: Dict) -> bool:
    return bool(item.get("regen") and item.get("base"))


TYPE_MAX = 40
_TYPE_TRIM = " \t\"'`“”‘’.,:;·-–—"
_NAME_END = ":·,의–—"
_IDENT = re.compile(r"[\d_./-]")


def _strip_lead(text: str, phrase: str) -> Optional[str]:
    if not phrase or not text.lower().startswith(phrase.lower()):
        return None
    rest = text[len(phrase):]
    if rest and not rest[0].isspace() and rest[0] not in _NAME_END:
        return None
    return rest.lstrip(_TYPE_TRIM + "의").strip()


def _base_tails(base: str):
    words = base.split()
    for k in range(len(words) - 1, 0, -1):
        tail = " ".join(words[-k:])
        if k >= 2 or (len(tail) >= 4 and _IDENT.search(tail)):
            yield tail


def compose_title(item: Dict, answer) -> str:
    base = str(item.get("base") or "")
    t = _one_line(answer).strip(_TYPE_TRIM)
    if t.endswith(GENERIC_SUFFIX):
        t = t[:-len(GENERIC_SUFFIX)].strip(_TYPE_TRIM)
    for name in item.get("names") or ():
        rest = _strip_lead(t, name)
        if rest is not None:
            t = rest
            break
    for tail in _base_tails(base):
        rest = _strip_lead(t, tail)
        if rest is not None:
            t = rest
            break
    if not base or not t or len(t) > TYPE_MAX:
        return ""
    return f"{base} {t} {GENERIC_SUFFIX}"


TITLE_RULES = (
    "Title rules (title_ko):\n"
    "- Name the vulnerability type in the title (e.g., 원격 코드 실행, SQL 인젝션, 인증 우회, XSS, 서비스 거부).\n"
    "- If the Title does not state the type (it is missing, only a CVE ID, or only a product name), "
    "take the type from the Desc and CWE and write \"<product> <type> 취약점\".\n"
    "- Keep product, vendor and component names as written."
)


def _one_line(text) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip()


def _fields(it: Dict, desc_limit: int) -> str:
    parts = [f"Title: {_one_line(it.get('title')) or '(none)'}"]
    if it.get("product"):
        parts.append(f"Product: {_one_line(it['product'])}")
    if it.get("cwe"):
        parts.append(f"CWE: {it['cwe']}")
    parts.append(f"Desc: {_one_line(it.get('description'))[:desc_limit]}")
    return " / ".join(parts)


def batch_prompt(chunk) -> str:
    numbered = "\n".join(f"{n}. {_fields(it, 500)}" for n, it in enumerate(chunk, 1))
    return f"""You are a translator that outputs ONLY valid JSON. No markdown, no code fences, no commentary.
For EACH numbered CVE below, translate its Title into Korean following the title rules, and summarize its Description into Korean (each max 2 short lines).
{TITLE_RULES}
Keep technical terms in English or Korean transliteration (e.g., "버퍼 오버플로우", "SQL 인젝션") — do NOT translate them literally.
Output EXACTLY one JSON array with {len(chunk)} objects in the same order, and nothing else:
[{{"n":1,"title_ko":"...","desc_ko":"..."}}{',...' if len(chunk) > 1 else ''}]

CVEs:
{numbered}"""


TYPE_RULES = (
    "Type rules (type_ko):\n"
    "- Give only the vulnerability type in Korean (e.g., 원격 코드 실행, SQL 인젝션, 인증 우회, XSS, 서비스 거부, 경로 탐색).\n"
    "- Take it from the Desc and CWE. Do not write product, vendor, component or version names, "
    "and do not add \"취약점\"."
)


def _type_fields(it: Dict, desc_limit: int) -> str:
    parts = [f"Title: {_one_line(it.get('title_ko'))}"]
    if it.get("title"):
        parts.append(f"Original: {_one_line(it['title'])}")
    if it.get("cwe"):
        parts.append(f"CWE: {it['cwe']}")
    parts.append(f"Desc: {_one_line(it.get('description'))[:desc_limit]}")
    if it.get("need_desc"):
        parts.append("Desc needed")
    return " / ".join(parts)


def type_prompt(chunk) -> str:
    numbered = "\n".join(f"{n}. {_type_fields(it, 500)}" for n, it in enumerate(chunk, 1))
    desc_rule = ("- desc_ko: only where the line ends with \"Desc needed\", summarize the Description into Korean "
                 "(max 2 short lines); otherwise \"\".\n" if any(it.get("need_desc") for it in chunk) else "")
    return f"""You are a translator that outputs ONLY valid JSON. No markdown, no code fences, no commentary.
Each numbered CVE below has a Korean title that names the product but not the kind of vulnerability.
For EACH, give the vulnerability type in Korean.
{TYPE_RULES}
{desc_rule}Keep technical terms in English or Korean transliteration (e.g., "버퍼 오버플로우", "SQL 인젝션") — do NOT translate them literally.
Output EXACTLY one JSON array with {len(chunk)} objects in the same order, and nothing else:
[{{"n":1,"type_ko":"...","desc_ko":"..."}}{',...' if len(chunk) > 1 else ''}]

CVEs:
{numbered}"""


def prompt_for(chunk) -> Tuple[str, str]:
    if chunk and all(asks_type(it) for it in chunk):
        return type_prompt(chunk), "type_ko"
    return batch_prompt(chunk), "title_ko"


_FENCE = re.compile(r"```(?:json)?")
_NUM = re.compile(r"\s*(\d+)")


def _answer_objects(text: str, keys=("title_ko", "desc_ko")) -> list:
    text = _FENCE.sub("", text or "").strip()
    try:
        whole = json.loads(text)
    except ValueError:
        whole = None
    if isinstance(whole, dict):
        whole = next((v for v in whole.values() if isinstance(v, list)), [whole])
    if isinstance(whole, list):
        return [o for o in whole if isinstance(o, dict)]
    found, decoder = [], json.JSONDecoder()
    i = text.find("{")
    while i != -1:
        try:
            obj, end = decoder.raw_decode(text, i)
        except ValueError:
            i = text.find("{", i + 1)
            continue
        if isinstance(obj, dict) and any(k in obj for k in keys):
            found.append(obj)
            i = text.find("{", end)
        else:
            i = text.find("{", i + 1)
    return found


def parse_batch_answer(text: str, size: int, key: str = "title_ko") -> Dict[int, Tuple[str, str]]:
    keys = tuple(dict.fromkeys((key, "title_ko", "desc_ko")))
    objs = _answer_objects(text, keys)
    nums = []
    for o in objs:
        m = _NUM.match(str(o.get("n", "")))
        nums.append(int(m.group(1)) if m else None)
    valid = [n for n in nums if n is not None]
    if valid and min(valid) == 0 and max(valid) < size and len(set(valid)) == len(valid):
        nums = [n + 1 if n is not None else None for n in nums]
    if not any(n is not None and 1 <= n <= size for n in nums):
        if len(objs) != size:
            return {}
        nums = list(range(1, size + 1))
    out: Dict[int, Tuple[str, str]] = {}
    for n, o in zip(nums, objs):
        if n is None or not 1 <= n <= size or n in out:
            continue
        title = str(o.get(key) or o.get("title_ko") or "").strip()
        desc = str(o.get("desc_ko") or "").strip()
        if title or desc:
            out[n] = (title, desc)
    return out


def review(item: Dict, answer: Tuple[str, str]) -> Dict:
    title_new = str(answer[0] or "").strip()
    if asks_type(item):
        title_new = compose_title(item, title_new)
    desc_new = str(answer[1] or "").strip()
    patch: Dict = {"ko_rule": TITLE_RULE}
    unusable = False
    if item["need_title"]:
        if (has_hangul(title_new) and not is_cve_id_only(title_new)
                and not (item["regen"] and is_generic_title(title_new))):
            patch["title_ko"] = title_new
        else:
            unusable = True
    if item["need_desc"]:
        if has_hangul(desc_new):
            patch["desc_ko"] = desc_new
        else:
            unusable = True
    if unusable:
        patch["ko_tried"] = item["key"]
    return patch