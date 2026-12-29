#!/usr/bin/env python3
"""Rebuild every machine-built ("feed") dataset from its public sources, in order.

Run: python3 -I pipeline/build_feeds.py WORK FEEDS [YYYY-MM-DD]
  WORK   scratch folder for downloads (raw, raw2, raw3, raw4 are made inside it). Downloads are untrusted data:
         every step runs with -I and nothing under WORK is executed.
  FEEDS  folder of built datasets. Start it from the previous build (the workflow restores it from its cache): a step
         that fails leaves that step's datasets as they were (the folder is put back as it stood before the step), and
         the failure is recorded in FEEDS/_build.json, with when each step last worked (steps_ok_at) and when each
         dataset was last written (datasets_at).
Steps: fetch.py and build_data.py (KEV, CVE, ATT&CK, ICS, leak-site and media baselines), build_gazetteer.py (the entity
gazetteer the collector's entities job matches against), fetch_defense.py and
build_defense.py (threat-informed defense), fetch_weaponization.py and build_weaponization.py (PoC and weaponization
dates; reads FEEDS/kev.json and FEEDS/early_warning.json), fetch_cvelist.py and build_baserates.py (weakness base rates by
product family over every CVE List V5 record; reads the same two datasets and fetch.py's KEV and CVSS-BT downloads).
Exit status 1 when any step failed. The workflow still saves FEEDS then: every step that worked is new, the rest stands.
"""
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
WORK, FEEDS = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
DAY = sys.argv[3] if len(sys.argv) > 3 else dt.date.today().isoformat()
RAW, RAW2, RAW3, RAW4, RAW5 = (os.path.join(WORK, d) for d in ("raw", "raw2", "raw3", "raw4", "raw5"))
for d in (WORK, FEEDS, RAW, RAW2, RAW3, RAW4, RAW5):
    os.makedirs(d, exist_ok=True)

STEPS = [
    ("fetch", ["fetch.py", RAW, RAW2, DAY]),
    ("build_data", ["build_data.py", RAW, RAW2, FEEDS, DAY]),
    ("build_gazetteer", ["build_gazetteer.py", RAW, RAW2, FEEDS, DAY]),
    ("fetch_defense", ["fetch_defense.py", RAW3]),
    ("build_defense", ["build_defense.py", RAW, RAW3, FEEDS, DAY]),
    ("fetch_weaponization", ["fetch_weaponization.py", RAW4, FEEDS]),
    ("build_weaponization", ["build_weaponization.py", RAW4, FEEDS, DAY]),
    ("fetch_cvelist", ["fetch_cvelist.py", RAW5, DAY]),
    ("build_baserates", ["build_baserates.py", RAW5, RAW, RAW2, FEEDS, DAY]),
]
# A build step needs its fetch; a failed fetch skips the build so yesterday's datasets stand.
NEEDS = {"build_data": "fetch", "build_gazetteer": "build_data", "build_defense": "fetch_defense", "build_weaponization": "fetch_weaponization",
         "build_baserates": ("fetch_cvelist", "build_data")}

now = lambda: dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
p = os.path.join(FEEDS, "_build.json")
try:
    prev = json.load(open(p))
except (OSError, ValueError):
    prev = {}
KEEP = os.path.join(WORK, "before")  # FEEDS as it stood before the running step
steps_ok_at, datasets_at = dict(prev.get("steps_ok_at") or {}), dict(prev.get("datasets_at") or {})


def files():
    return {f: os.stat(os.path.join(FEEDS, f)).st_mtime_ns for f in os.listdir(FEEDS) if f.endswith(".json") and f != "_build.json"}


def put_back():
    for f in files():
        os.remove(os.path.join(FEEDS, f))
    for f in os.listdir(KEEP):
        shutil.copy2(os.path.join(KEEP, f), os.path.join(FEEDS, f))


results = {}
for name, (script, *args) in STEPS:
    need = NEEDS.get(name, ())
    bad = [n for n in ((need,) if isinstance(need, str) else need) if results.get(n, {}).get("status") in ("failed", "skipped")]
    if bad:
        results[name] = {"status": "skipped", "reason": ", ".join(bad) + " did not run through"}
        print(f"== {name}: skipped ({', '.join(bad)} did not run through)", flush=True)
        continue
    t0 = time.time()
    print(f"== {name}", flush=True)
    shutil.rmtree(KEEP, ignore_errors=True)
    os.makedirs(KEEP)
    before = files()
    for f in before:
        shutil.copy2(os.path.join(FEEDS, f), os.path.join(KEEP, f))
    try:
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, script), *args], cwd=WORK, capture_output=True, text=True, timeout=3600)
        code, out, err = r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        code, out, err = 124, "", "no end after 3600 seconds"
    print((out[-3000:] + ("\n" + err[-3000:] if err else "")).strip(), flush=True)
    results[name] = {"status": "failed" if code else "ok", "exit": code, "seconds": round(time.time() - t0, 1)}
    if code:
        results[name]["error"] = (err or out)[-600:]
        put_back()
    else:
        steps_ok_at[name] = now()
        datasets_at.update({f[:-5]: steps_ok_at[name] for f, m in files().items() if before.get(f) != m})

core_ok = results["build_data"]["status"] == "ok"
doc = {"at": now() if core_ok else prev.get("at"), "date": DAY if core_ok else prev.get("date"), "attempted": now(), "steps": results,
       "steps_ok_at": steps_ok_at, "datasets_at": datasets_at}
json.dump(doc, open(p, "w"), indent=1)
print(json.dumps(doc, indent=1))
sys.exit(0 if all(r["status"] == "ok" for r in results.values()) else 1)
