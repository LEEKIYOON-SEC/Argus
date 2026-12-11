import datetime
import json
import os
import subprocess
import sys
import tempfile
import time
from typing import Dict, Iterator, List, Optional, Set, Tuple

import pages
from fields import CVE_RE
from logger import logger

_OUT = os.path.join(pages.DATA_DIR, "rule-trials.json")
_INDEX = os.path.join(pages.DATA_DIR, "detection-rules.json")
_GIT_TIMEOUT = 900
_MAX_FILE = 512 * 1024
_SAMPLE = 20
_NEW_IDS = 1000

TRIALS = (
    {"key": "sentinel", "label": "Microsoft Sentinel", "repo": "Azure/Azure-Sentinel", "license": "MIT",
     "patterns": ("/Detections/**/*.yaml", "/Hunting Queries/**/*.yaml",
                  "/Solutions/*/Analytic*/**/*.yaml", "/Solutions/*/Hunting*/**/*.yaml")},
    {"key": "secops", "label": "Google SecOps", "repo": "chronicle/detection-rules", "license": "Apache-2.0",
     "patterns": ("/rules/**/*.yaral",)},
    {"key": "elastic", "label": "Elastic", "repo": "elastic/detection-rules", "license": "Elastic-2.0", "link_only": True,
     "patterns": ("/rules/**/*.toml", "/rules_building_block/**/*.toml", "/hunting/**/*.toml")},
)


def _git(args: List[str], cwd: Optional[str] = None) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, timeout=_GIT_TIMEOUT,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def sparse_files(url: str, patterns, dest: str) -> Iterator[Tuple[str, str]]:
    _git(["clone", "--quiet", "--depth", "1", "--filter=blob:none", "--sparse", url, dest])
    _git(["sparse-checkout", "set", "--no-cone", *patterns], cwd=dest)
    for root, dirs, files in os.walk(dest):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in sorted(files):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, dest).replace(os.sep, "/")
            if "/_deprecated/" in f"/{rel}" or os.path.getsize(full) > _MAX_FILE:
                continue
            with open(full, encoding="utf-8", errors="ignore") as f:
                yield rel, f.read()


def measure(trial: Dict, files: Iterator[Tuple[str, str]], indexed: Dict[str, List[Dict]]) -> Dict:
    by_cve: Dict[str, List[str]] = {}
    total = with_cve = 0
    for path, text in files:
        total += 1
        found = {c.upper() for c in CVE_RE.findall(text)}
        if found:
            with_cve += 1
        for cve in found:
            by_cve.setdefault(cve, []).append(path)
    absent = sorted((c for c in by_cve if c not in indexed), reverse=True)
    lacking = sorted((c for c in by_cve if not any(isinstance(e, dict) and e.get("engine") != "nuclei"
                                                   for e in indexed.get(c) or [])), reverse=True)
    base = f"https://github.com/{trial['repo']}/blob/HEAD/"
    sample = [{"cve": c, "path": by_cve[c][0], "url": base + by_cve[c][0]} for c in lacking[:_SAMPLE]]
    return {"label": trial["label"], "repo": trial["repo"], "license": trial["license"],
            "link_only": bool(trial.get("link_only")), "files": total, "files_with_cve": with_cve,
            "cves": len(by_cve), "not_in_index": len(absent), "without_detection": len(lacking),
            "new_ids": lacking[:_NEW_IDS], "sample": sample}


def _indexed() -> Dict[str, List[Dict]]:
    try:
        with open(_INDEX, encoding="utf-8") as f:
            return (json.load(f) or {}).get("rules") or {}
    except (OSError, ValueError):
        payload = pages.fetch_published_json("detection-rules.json", timeout=180)
        return (payload or {}).get("rules") or {}


def run_trials(indexed: Dict[str, List[Dict]], fetch=sparse_files) -> Dict[str, Dict]:
    out: Dict[str, Dict] = {}
    for trial in TRIALS:
        started = time.time()
        try:
            with tempfile.TemporaryDirectory(prefix=f"argus-trial-{trial['key']}-") as tmp:
                result = measure(trial, fetch(f"https://github.com/{trial['repo']}.git", trial["patterns"],
                                              os.path.join(tmp, "repo")), indexed)
        except (OSError, subprocess.SubprocessError) as e:
            detail = getattr(e, "stderr", b"") or b""
            reason = (detail.decode("utf-8", "ignore") if isinstance(detail, bytes) else str(detail)).strip()
            logger.warning(f"  ⚠️ 시험 출처 {trial['label']} 실패 → 건너뜀: {e} {reason[:300]}")
            result = {"label": trial["label"], "repo": trial["repo"], "license": trial["license"],
                      "error": str(e)[:300]}
        result["seconds"] = round(time.time() - started, 1)
        out[trial["key"]] = result
        if "error" not in result:
            logger.info(f"  🧪 {trial['label']}: 파일 {result['files']:,} · CVE {result['cves']:,} · "
                        f"색인에 없던 CVE {result['not_in_index']:,} · 탐지 룰이 없던 CVE {result['without_detection']:,} "
                        f"({result['seconds']}초)")
    return out


def main() -> int:
    logger.info("시험 출처 측정 — 색인에 넣지 않고 건수만 잰다")
    indexed = _indexed()
    if not indexed:
        logger.error("견줄 룰 색인이 없다 — 측정하지 않는다")
        return 1
    payload = {"_note": "시험 출처 측정(src/rule_trials.py) — 화면 · 파이프라인은 읽지 않는다. CVE 는 파일 전체에서 찾은 어림",
               "measured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
               "index_cves": len(indexed), "trials": run_trials(indexed)}
    os.makedirs(pages.DATA_DIR, exist_ok=True)
    tmp = _OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    os.replace(tmp, _OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())