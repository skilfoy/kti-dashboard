#!/usr/bin/env python3
"""Are the machine-built datasets on the public site current? A check without a model, for the "Feeds watch" workflow.

Run: python3 -I pipeline/feeds_watch.py SITE_JSON [--now 2026-12-29T08:47:00Z]
     python3 -I pipeline/feeds_watch.py --self-test
SITE_JSON is the public site's /site.json, so the check sees what a reader sees, whichever step went wrong: a download,
a build, a run that never started or a deploy that failed. Prints one JSON object: {"ok": bool, "problems": [...]}. Exit
status is 0 either way; the workflow reads the JSON and keeps one GitHub issue open while "ok" is false. Problems:
  - a machine-built dataset last written longer ago than its catalog entry allows (staleAfterHours, 48)
  - a rebuild step that has not worked for 24 hours, so one missed download between two good rebuilds stays quiet
The analyst-authored datasets have their own watch (pipeline/reassessment_watch.py).
"""
import datetime as dt
import json
import sys

STEP_HOURS = 24


def hours(at, now):
    try:
        return (now - dt.datetime.fromisoformat(str(at).replace("Z", "+00:00"))).total_seconds() / 3600
    except (TypeError, ValueError):
        return None


def judge(site, now):
    problems, late = [], {}
    built = {k: d for k, d in (site.get("datasets") or {}).items() if d.get("kind") == "file" and (d.get("updated") or {}).get("by") == "Site build"}
    if not built:
        problems.append("The site's catalog names no machine-built dataset with a build time.")
    for name, d in sorted(built.items()):
        age = hours(d["updated"].get("at"), now)
        if age is None or age > d.get("staleAfterHours", 48):
            late.setdefault(d["updated"].get("at"), []).append(name)
    for at, names in sorted(late.items(), key=lambda x: str(x[0])):
        problems.append(f"{len(names)} dataset{'' if len(names) == 1 else 's'} last built {at}: {', '.join(names)}.")
    feeds = site.get("feeds") or {}
    ok_at = feeds.get("steps_ok_at") or {}
    for step, status in (feeds.get("steps") or {}).items():
        age = hours(ok_at.get(step), now)
        if status != "ok" and (age is None or age > STEP_HOURS):
            problems.append(f"Rebuild step {step} {status}; it last worked {ok_at.get(step) or 'before this was recorded'}.")
    return {"ok": not problems, "problems": problems, "built": site.get("built"), "attempted": feeds.get("attempted")}


def self_test():
    now = dt.datetime(2026, 12, 29, 9, 0, tzinfo=dt.timezone.utc)
    new, old = "2026-12-29T02:40:00Z", "2026-12-07T10:50:00Z"
    row = lambda at, by="Site build": {"kind": "file", "staleAfterHours": 48, "updated": {"at": at, "by": by}}
    site = lambda data, steps=None, ok_at=None: {"built": new, "datasets": data, "feeds": {"at": new, "steps": steps or {}, "steps_ok_at": ok_at or {}}}
    assert judge(site({"kev": row(new)}, {"fetch": "ok"}), now)["ok"]
    r = judge(site({"kev": row(old), "groups": row(old), "defense": row(new)}), now)
    assert r["problems"] == [f"2 datasets last built {old}: groups, kev."], r
    assert judge(site({"kev": row(new), "theaters": row(old, "Daily reassessment"), "live": {"kind": "query"}}), now)["ok"], "authored and live data are not this watch's"
    assert judge(site({"kev": row(new)}, {"fetch": "failed"}, {"fetch": new}), now)["ok"], "one failure after a good rebuild today"
    r = judge(site({"kev": row(new)}, {"fetch_cvelist": "failed", "build_baserates": "skipped"}, {"fetch_cvelist": old}), now)
    assert len(r["problems"]) == 2 and old in r["problems"][0], r
    assert not judge(site({"kev": row(None)}), now)["ok"]
    assert not judge({}, now)["ok"], "an empty answer is a problem, not a pass"
    print("PASS 7 checks (feeds watch)")


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--self-test" in args:
        self_test()
        sys.exit(0)
    now = dt.datetime.now(dt.timezone.utc)
    if "--now" in args:
        now = dt.datetime.fromisoformat(args[args.index("--now") + 1].replace("Z", "+00:00"))
        del args[args.index("--now"):args.index("--now") + 2]
    try:
        site = json.load(open(args[0], encoding="utf-8"))
    except (OSError, ValueError):
        site = {}
    print(json.dumps(judge(site, now), indent=1))
