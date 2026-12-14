#!/usr/bin/env python3
import email.utils
import json
import os
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional, Tuple

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import pages

WORKERS = 8
TIMEOUT_S = 60
SETTLE_S = 15
ROUNDS = 3
ROUND_WAIT_S = 20
SKEW_S = 120
SHOWN = 15
OLD = "old"
_UA = {"User-Agent": "argus-deploy-check"}

Probe = Tuple[Optional[int], Optional[int], Optional[float]]


def bundle_sizes(tar_path: str) -> Dict[str, int]:
    with tarfile.open(tar_path) as tar:
        return {(m.name[2:] if m.name.startswith("./") else m.name): m.size for m in tar.getmembers() if m.isfile()}


def _number(value) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _seconds(value) -> Optional[float]:
    if not value:
        return None
    try:
        return email.utils.parsedate_to_datetime(value).timestamp()
    except (TypeError, ValueError, IndexError):
        return None


def head(url: str) -> Probe:
    try:
        req = urllib.request.Request(url, method="HEAD", headers=_UA)
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return r.status, _number(r.headers.get("Content-Length")), _seconds(r.headers.get("Last-Modified"))
    except urllib.error.HTTPError as e:
        return e.code, None, None
    except Exception:
        return None, None, None


def verdict(want: int, probe: Probe, since: Optional[float]) -> str:
    status, size, modified = probe
    if status is None:
        return "응답 없음"
    if status == 404:
        return "없음(404)"
    if status != 200:
        return f"HTTP {status}"
    if since is not None and modified is not None and modified < since - SKEW_S:
        return OLD
    if size is None:
        return ""
    if size == 0 and want > 0:
        return f"빈 파일(0바이트, 묶음 {want:,}B)"
    if size != want:
        return f"크기 다름(사이트 {size:,}B · 묶음 {want:,}B)"
    return ""


def _probe_all(base: str, paths: List[str], probe: Callable[[str], Probe]) -> Dict[str, Probe]:
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        return dict(zip(paths, pool.map(lambda p: probe(base + urllib.parse.quote(p)), paths)))


def check(base: str, sizes: Dict[str, int], since: Optional[float], probe: Callable[[str], Probe] = head,
          sleep: Callable[[float], None] = time.sleep, rounds: int = ROUNDS, wait: float = ROUND_WAIT_S) -> Dict:

    def judge(paths: List[str]) -> Dict[str, str]:
        found = _probe_all(base, paths, probe)
        out = {}
        for p in paths:
            v = verdict(sizes[p], found[p], since)
            if v:
                out[p] = v
        return out

    pending = judge(sorted(sizes))
    for _ in range(rounds):
        if not pending:
            break
        sleep(wait)
        pending = judge(sorted(pending))
    return {"files": len(sizes), "problems": {p: v for p, v in pending.items() if v != OLD},
            "old": sorted(p for p, v in pending.items() if v == OLD)}


def notify(text: str) -> bool:
    url = os.environ.get("SLACK_WEBHOOK_URL", "")
    if not url:
        print("  (SLACK_WEBHOOK_URL 이 없어 알리지 못함)", flush=True)
        return False
    req = urllib.request.Request(url, data=json.dumps({"text": text}).encode("utf-8"),
                                 headers={"Content-Type": "application/json", **_UA})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return 200 <= r.status < 300
    except Exception as e:
        print(f"  Slack 알림 실패: {type(e).__name__}", flush=True)
        return False


def _output(value: str) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(f"verdict={value}\n")


def _tail() -> str:
    redeployed = os.environ.get("ARGUS_REDEPLOYED", "")
    note = {"success": "같은 묶음을 한 번 더 올린 뒤에도 남았습니다.",
            "failure": "같은 묶음을 다시 올리는 것도 실패했습니다."}.get(redeployed, "")
    run = os.environ.get("ARGUS_RUN_URL", "")
    return "".join(f"\n{x}" for x in (note, f"실행: {run}" if run else "") if x)


def main(argv: List[str], probe: Callable[[str], Probe] = head, sleep: Callable[[float], None] = time.sleep) -> int:
    alert = "--alert" in argv
    args = [a for a in argv if not a.startswith("--")]
    started = time.time()
    base = os.environ.get("ARGUS_PAGE_URL") or pages.base_url() or ""
    if base and not base.endswith("/"):
        base += "/"
    since = _number(os.environ.get("ARGUS_DEPLOY_AT"))
    try:
        if not args:
            raise ValueError("묶음 경로가 없다")
        if not base:
            raise ValueError("사이트 주소를 모른다(ARGUS_PAGE_URL · GITHUB_REPOSITORY)")
        sizes = bundle_sizes(args[0])
        if not sizes:
            raise ValueError("묶음에 파일이 없다")
    except (OSError, ValueError, tarfile.TarError) as e:
        print(f"[!] 배포 확인을 하지 못함: {e}", flush=True)
        _output("unknown")
        if alert:
            notify(f"⚠️ Argus 사이트 배포 확인을 하지 못했습니다: {e}{_tail()}")
        return 1

    sleep(SETTLE_S)
    result = check(base, sizes, since, probe=probe, sleep=sleep)
    took = time.time() - started
    problems, old = result["problems"], result["old"]
    old_note = f" · 옛 배포로 보이는 파일 {len(old)}개(새 배포가 아직 안 보임)" if old else ""
    if not problems:
        print(f"배포 확인: 파일 {result['files']:,}개 모두 괜찮음{old_note} ({took:.0f}초)", flush=True)
        _output("ok")
        return 0

    kinds: Dict[str, int] = {}
    for reason in problems.values():
        kind = reason.split("(")[0]
        kinds[kind] = kinds.get(kind, 0) + 1
    summary = " · ".join(f"{k} {n}" for k, n in sorted(kinds.items(), key=lambda kv: -kv[1]))
    shown = sorted(problems)[:SHOWN]
    print(f"[!] 배포 확인: 파일 {result['files']:,}개 중 문제 {len(problems):,}개 — {summary}{old_note} ({took:.0f}초)",
          flush=True)
    for p in shown:
        print(f"  ✗ {p}: {problems[p]}", flush=True)
    if len(problems) > len(shown):
        print(f"  … 그 밖 {len(problems) - len(shown):,}개", flush=True)
    _output("broken")
    if alert:
        names = ", ".join(shown[:5]) + (f" 외 {len(problems) - 5:,}개" if len(problems) > 5 else "")
        notify(f"🚨 Argus 사이트 배포 확인: 파일 {len(problems):,}개가 제대로 나가지 않았습니다({summary}). "
               f"화면이 깨졌을 수 있습니다.\n{names}{_tail()}")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
