#!/usr/bin/env python3
"""Readable reports from FortiCNAPP IaC scan results.

Reads the JSON that `lacework iac scan --save-result <file>` writes.

One result in, a scan report out:

    forticnapp_iac_report.py result.json --summary --junit junit.xml \\
        --codequality gl-code-quality-report.json --html report.html

Many results in (files or folders), a period report out, for a review cycle:

    forticnapp_iac_report.py results/ --group pci --html pci-period.html

Outputs, all optional:
  --summary            failed findings as a short table on stdout, with the full
                       check list in a collapsed GitLab log section
  --junit FILE         JUnit XML (GitLab Tests tab, most CI systems)
  --codequality FILE   GitLab Code Quality JSON
  --markdown FILE      Markdown, for a GitHub job summary or a merge request note
  --html FILE          one-page HTML report

Exit codes: 0 done, 1 findings left (with --fail-on-match), 2 bad input.

Standard library only. Python 3.10 or later.
"""
import argparse
import csv
import hashlib
import html
import json
import os
import pathlib
import re
import sys
import time
from collections import defaultdict
from xml.etree import ElementTree as ET

__version__ = "0.3.0"

RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CQ_SEVERITY = {"critical": "blocker", "high": "critical", "medium": "major", "low": "minor", "info": "info"}
COLOUR = {"critical": "#b3261e", "high": "#da291c", "medium": "#c77d12", "low": "#6b7680", "info": "#9aa3ab"}
UNMAPPED = "Not mapped"
TITLES = {}   # requirement -> short title, from requirements.tsv beside the map


# ------------------------------------------------------------------ input

def load_results(paths):
    """Return scan results, oldest first. Accepts files and folders of *.json."""
    files = []
    for p in map(pathlib.Path, paths):
        files += sorted(p.glob("**/*.json")) if p.is_dir() else [p]
    scans = []
    for f in files:
        try:
            with open(f) as fh:
                data = json.load(fh)
        except (OSError, ValueError) as err:
            fail(f"cannot read {f}: {err}. Check the output of the lacework iac scan step.")
        if isinstance(data, dict) and "findings" in data:
            data["_file"] = str(f)
            scans.append(data)
    if not scans:
        fail("no scan results found in " + ", ".join(paths))
    return sorted(scans, key=lambda d: d.get("completedAt") or "")


def fail(msg):
    """Exit 2 on bad input, so a pipeline can tell it from exit 1 (findings left)."""
    print("error: " + msg, file=sys.stderr)
    sys.exit(2)


def branch_of(scan):
    return scan.get("gitRepoName", scan["_file"]) + "@" + (scan.get("gitBranch") or "?")


def load_map(path):
    """policy_id or checkov_id -> requirement, from a TSV with a pci_requirement column."""
    out = {}
    if not path:
        return out
    with open(path, newline="") as fh:
        for row in csv.DictReader(fh, delimiter="\t"):
            req = (row.get("pci_requirement") or row.get("requirement") or "").strip()
            ids = [row.get("policy_id") or ""] + (row.get("checkov_id") or "").split(",")
            for pid in ids:
                pid = re.sub(r"\(.*?\)", "", pid).strip()
                if pid and req:
                    out[pid] = req
    titles = pathlib.Path(path).with_name("requirements.tsv")
    if titles.exists():
        with open(titles, newline="") as fh:
            TITLES.update({r["requirement"].strip(): r["title"].strip()
                           for r in csv.DictReader(fh, delimiter="\t") if r.get("requirement")})
    return out


def req_label(req):
    title = TITLES.get(req)
    return f"PCI DSS 4.0 requirement {req}" + (f": {title}" if title else "")


def sev(f):
    return (f.get("severity") or "info").lower()


def requirements(f, mapping):
    """Requirements a finding maps to. Custom policies named pci_dss_<a>_<b>_<c>_* map to a.b.c;
    a map entry may list several, comma-separated."""
    pid = f.get("policyId") or ""
    m = re.match(r"c-opl-pci-dss-(\d+)-(\d+)-(\d+)", pid)
    if m:
        return [".".join(m.groups())]
    return [r.strip() for r in (mapping.get(pid) or "").split(",") if r.strip()]


def req_key(req):
    return [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in (req or "~").split(".")]


def failed_findings(scan, min_sev):
    out = [f for f in scan.get("findings") or []
           if not f.get("pass") and not f.get("isSuppressed")
           and RANK.get(sev(f), 4) <= RANK[min_sev]]
    return sorted(out, key=lambda f: (RANK.get(sev(f), 4), f.get("policyId", "")))


def short(text, limit=180):
    text = (text or "").strip()
    first = re.split(r"(?<=[.!?])\s", text, maxsplit=1)[0]
    return first if len(first) <= limit else first[:limit].rsplit(" ", 1)[0] + "..."


def day(ts):
    return (ts or "")[:10]


# ------------------------------------------------------------------ scan outputs

def write_summary(scan, failed, min_sev, out=sys.stdout):
    findings = scan.get("findings") or []
    passed = sum(bool(f.get("pass")) for f in findings)
    print(f"\nFortiCNAPP IaC: {len(failed)} failed at {min_sev} or above. "
          f"{len(findings)} checks in all: {passed} passed, {len(findings) - passed} failed.\n", file=out)
    if failed:
        w = max(len(f["policyId"]) for f in failed)
        loc = {id(f): f"{f.get('filePath')}:{f.get('line')}" for f in failed}
        lw = max(len(v) for v in loc.values())
        print(f"{'SEVERITY':9} {'POLICY':{w}}  {'LOCATION':{lw}}  TITLE", file=out)
        for f in failed:
            print(f"{f.get('severity', ''):9} {f['policyId']:{w}}  {loc[id(f)]:{lw}}  {f.get('title', '')}", file=out)
    gitlab = bool(os.environ.get("GITLAB_CI"))     # collapsible sections are GitLab log markup
    now = int(time.time())
    head = f"All {len(findings)} checks, passed and failed"
    print(f"\x1b[0Ksection_start:{now}:all_checks[collapsed=true]\r\x1b[0K{head}" if gitlab else f"\n{head}:", file=out)
    for f in findings:
        state = "pass" if f.get("pass") else "FAIL"
        print(f"  {state}  {f.get('severity', ''):8} {f.get('policyId')}  {f.get('filePath')}:{f.get('line')}", file=out)
    if gitlab:
        print(f"\x1b[0Ksection_end:{now}:all_checks\r\x1b[0K", file=out)


def write_junit(scan, min_sev, path):
    suite = ET.Element("testsuite", name="FortiCNAPP IaC")
    for f in scan.get("findings") or []:
        if f.get("isSuppressed"):
            continue
        tc = ET.SubElement(suite, "testcase",
                           classname=f"{f.get('severity', '')} {f.get('filePath', '')}",
                           name=f"{f.get('title', '')} [{f.get('resource', '')}]",
                           file=f.get("filePath", ""))
        if not f.get("pass") and RANK.get(sev(f), 4) <= RANK[min_sev]:
            fail = ET.SubElement(tc, "failure", message=f"{f.get('policyId')} {f.get('severity', '')}")
            fail.text = (f"{f.get('description', '')}\n\n"
                         f"{f.get('filePath')}:{f.get('line')}  {f.get('resource')}")
    ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)


def write_codequality(failed, path):
    issues = []
    for f in failed:
        key = f"{f.get('policyId')}|{f.get('filePath')}|{f.get('resource')}"
        issues.append({
            "description": f"{f.get('title', '')} ({f.get('resource', '')})",
            "check_name": f.get("policyId"),
            "fingerprint": hashlib.sha256(key.encode()).hexdigest(),
            "severity": CQ_SEVERITY.get(sev(f), "info"),
            "location": {"path": re.sub(r"^\./", "", f.get("filePath") or ""),
                         "lines": {"begin": int(f.get("line") or 1)}},
        })
    with open(path, "w") as fh:
        json.dump(issues, fh, indent=1)


def groups_for(findings, group, mapping, label_of=req_label):
    if group == "pci":
        by = defaultdict(list)
        for f in findings:
            for req in requirements(f, mapping) or [UNMAPPED]:
                by[req].append(f)
        keys = sorted(by, key=lambda r: (r == UNMAPPED, req_key(r)))
        return [(UNMAPPED if k == UNMAPPED else label_of(k), by[k]) for k in keys]
    out = [(s.title(), [f for f in findings if sev(f) == s]) for s in RANK]
    return [g for g in out if g[1]]


def write_markdown(scan, failed, group, mapping, path):
    lines = [f"### FortiCNAPP IaC: {len(failed)} failed findings", ""]
    lines.append(f"`{scan.get('gitRepoName', '')}` on `{scan.get('gitBranch', '')}` "
                 f"at `{(scan.get('gitCommit') or '')[:8]}`")
    for title, items in groups_for(failed, group, mapping):
        lines += ["", f"**{title}** ({len(items)})", "",
                  "| Severity | Finding | Location |", "|---|---|---|"]
        for f in items:
            lines.append(f"| {f.get('severity', '')} | {f.get('title', '')} | "
                         f"`{f.get('filePath')}:{f.get('line')}` |")
    with open(path, "w") as fh:
        fh.write("\n".join(lines) + "\n")


# ------------------------------------------------------------------ HTML

CSS = """
body{font:14px/1.45 -apple-system,"Segoe UI",Inter,sans-serif;color:#323e48;margin:32px;max-width:1200px}
h1{font-size:22px;margin:0 0 4px} .meta{color:#5a646c;margin-bottom:12px}
.chip{color:#fff;border-radius:12px;padding:3px 10px;margin-right:6px;font-weight:600;font-size:13px}
table{border-collapse:collapse;width:100%;margin-top:16px} td,th{border-bottom:1px solid #e3e6e9;padding:8px;vertical-align:top;text-align:left}
th{font-size:12px;color:#5a646c;font-weight:600}
tr.grp td{background:#f1f3f6;font-weight:700;padding:10px 8px} tr.grp span{color:#8a939b;font-weight:500;margin-left:6px}
.sev{color:#fff;border-radius:4px;padding:1px 7px;font-size:12px;font-weight:600}
.st{border-radius:4px;padding:1px 7px;font-size:12px;font-weight:600}
.open{background:#fbe4e2;color:#b3261e} .fixed{background:#e2f3ea;color:#1f7a4d}
.desc{color:#5a646c;font-size:12.5px;margin-top:3px} code{font-size:12.5px}
"""


def chips(findings):
    counts = defaultdict(int)
    for f in findings:
        counts[sev(f)] += 1
    return "".join(f'<span class="chip" style="background:{COLOUR[s]}">{s.title()} {counts[s]}</span>'
                   for s in RANK if counts[s])


def page(title, meta, body):
    e = html.escape
    return (f'<!DOCTYPE html><html><head><meta charset="utf-8"><title>{e(title)}</title>'
            f"<style>{CSS}</style></head><body><h1>{e(title)}</h1>{meta}{body}</body></html>")


def write_scan_html(scan, failed, group, mapping, path):
    e = html.escape
    rows = []
    for title, items in groups_for(failed, group, mapping):
        rows.append(f'<tr class="grp"><td colspan="4">{e(title)} <span>{len(items)}</span></td></tr>')
        for f in items:
            rows.append(
                f'<tr><td><span class="sev" style="background:{COLOUR[sev(f)]}">{e(f.get("severity", ""))}</span></td>'
                f'<td><b>{e(f.get("title", ""))}</b><div class="desc">{e(short(f.get("description")))}</div></td>'
                f'<td><code>{e(f.get("filePath", ""))}:{f.get("line")}</code><div class="desc">{e(f.get("resource", ""))}</div></td>'
                f'<td><code>{e(f.get("policyId", ""))}</code></td></tr>')
    passed = sum(bool(f.get("pass")) for f in scan.get("findings") or [])
    meta = (f'<div class="meta">{e(scan.get("gitRepoName", ""))}, branch {e(scan.get("gitBranch", ""))} '
            f'at {e((scan.get("gitCommit") or "")[:8])}. Scanned {e(day(scan.get("completedAt")))}.</div>'
            f'<div>{chips(failed)}</div><div class="meta" style="margin-top:10px">{len(failed)} failed, '
            f'{passed} passed{suppressed_note([scan])}. '
            f'Grouped by {"PCI DSS requirement" if group == "pci" else "severity"}.</div>')
    with open(path, "w") as fh:
        fh.write(page("FortiCNAPP IaC report", meta, f"<table>{''.join(rows)}</table>"))


def period_rows(scans, min_sev):
    """One row per repository, policy and resource, across the scans in the period."""
    latest, by_repo = {}, defaultdict(list)
    for s in scans:                                   # oldest first, so the last write wins
        latest[branch_of(s)] = s
        by_repo[branch_of(s)].append(s)
    rows = {}
    for s in scans:
        repo = branch_of(s)
        for f in failed_findings(s, min_sev):
            key = (repo, f.get("policyId"), f.get("resource"))
            r = rows.setdefault(key, {"f": f, "repo": repo, "first": s.get("completedAt"), "runs": 0})
            r["last"] = s.get("completedAt")
            r["runs"] += 1
    for r in rows.values():
        later = [s for s in by_repo[r["repo"]] if (s.get("completedAt") or "") > (r["last"] or "")]
        r["open"] = not later
        r["fixed"] = later[0].get("completedAt") if later else None
    return list(rows.values()), latest


def write_period_html(scans, group, mapping, min_sev, path):
    e = html.escape
    rows, latest = period_rows(scans, min_sev)
    open_f = [r["f"] for r in rows if r["open"]]
    body = ['<table><tr><th style="width:80px">Severity</th><th>Finding</th><th>Repository and resource</th>'
            '<th style="width:110px">First seen</th><th style="width:110px">Status</th></tr>']
    keyed = {id(r["f"]): r for r in rows}
    for title, items in groups_for([r["f"] for r in rows], group, mapping):
        n_open = sum(keyed[id(f)]["open"] for f in items)
        body.append(f'<tr class="grp"><td colspan="5">{e(title)} <span>{n_open} open, '
                    f'{len(items) - n_open} fixed</span></td></tr>')
        for f in sorted(items, key=lambda f: (not keyed[id(f)]["open"], RANK.get(sev(f), 4))):
            r = keyed[id(f)]
            status = ('<span class="st open">Open</span>' if r["open"]
                      else f'<span class="st fixed">Fixed</span><div class="desc">gone from the scan of {e(day(r["fixed"]))}</div>')
            body.append(
                f'<tr><td><span class="sev" style="background:{COLOUR[sev(f)]}">{e(f.get("severity", ""))}</span></td>'
                f'<td><b>{e(f.get("title", ""))}</b><div class="desc"><code>{e(f.get("policyId", ""))}</code></div></td>'
                f'<td>{e(r["repo"])}<div class="desc">{e(f.get("resource", ""))}</div></td>'
                f'<td>{e(day(r["first"]))}</td><td>{status}</td></tr>')
    body.append("</table>")
    summary = requirement_summary(scans, rows, mapping) if group == "pci" else ""
    repos = ", ".join(e(b) for b in sorted(latest)) if len(latest) <= 3 else f"{len(latest)} repository branches"
    meta = (f'<div class="meta">{len(scans)} scan{"s" if len(scans) != 1 else ""} of {repos}, '
            f'{e(day(scans[0].get("completedAt")))} to {e(day(scans[-1].get("completedAt")))}. '
            f'Findings at {min_sev} or above.</div><div>{chips(open_f)}</div>'
            f'<div class="meta" style="margin-top:10px">{len(open_f)} open at the latest scan, '
            f'{len(rows) - len(open_f)} fixed during the period{suppressed_note(list(latest.values()))}.</div>')
    with open(path, "w") as fh:
        fh.write(page("FortiCNAPP IaC period report", meta, summary + "".join(body)))


def suppressed_note(scans):
    n = sum(bool(f.get("isSuppressed")) for s in scans for f in s.get("findings") or [])
    return f", {n} suppressed at the latest scan and not shown" if n else ""


def requirement_summary(scans, rows, mapping):
    """Per requirement: in how many scans its checks ran, and what is open or fixed."""
    ran = defaultdict(int)
    for s in scans:
        for req in {r for f in s.get("findings") or [] for r in requirements(f, mapping)}:
            ran[req] += 1
    counts = defaultdict(lambda: [0, 0])
    for r in rows:
        for req in requirements(r["f"], mapping):
            counts[req][0 if r["open"] else 1] += 1
    out = ['<table><tr><th>PCI DSS 4.0 requirement</th><th>Scans with the check</th>'
           '<th>Open</th><th>Fixed in period</th></tr>']
    for req in sorted(ran, key=req_key):
        o, fx = counts[req]
        title = f'<div class="desc">{html.escape(TITLES[req])}</div>' if req in TITLES else ""
        out.append(f"<tr><td><b>{req}</b>{title}</td><td>{ran[req]} of {len(scans)}</td>"
                   f"<td>{o or '&ndash;'}</td><td>{fx or '&ndash;'}</td></tr>")
    out.append("</table><h2 style=\"font-size:17px;margin-top:28px\">Findings by requirement</h2>")
    return "".join(out)


# ------------------------------------------------------------------ main

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results", nargs="+", help="result JSON files or folders")
    ap.add_argument("--summary", action="store_true")
    ap.add_argument("--junit")
    ap.add_argument("--codequality")
    ap.add_argument("--markdown")
    ap.add_argument("--html")
    ap.add_argument("--min-severity", default="low", choices=list(RANK))
    ap.add_argument("--map", help="TSV mapping policy IDs to requirements, e.g. pci-dss-4/policy-map.tsv")
    ap.add_argument("--group", choices=["severity", "pci"], default="severity")
    ap.add_argument("--branch", help="use only results from this branch, e.g. main")
    ap.add_argument("--since", help="use only results completed on or after this date, YYYY-MM-DD")
    ap.add_argument("--fail-on-match", action="store_true",
                    help="exit 1 when a failed finding at or above --min-severity is left")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)

    scans = load_results(a.results)
    if a.since:
        scans = [s for s in scans if (s.get("completedAt") or "")[:10] >= a.since] or fail(f"no results since {a.since}")
    if a.branch:
        scans = [s for s in scans if s.get("gitBranch") == a.branch] or fail(f"no results from branch {a.branch}")
    if len({branch_of(s) for s in scans}) > len({s.get("gitRepoName") for s in scans}):
        print("note: results come from more than one branch of a repository. "
              "Pass --branch with the default branch for an evidence report.", file=sys.stderr)
    mapping = load_map(a.map)
    if a.group == "pci" and not mapping:
        print("note: no --map given, only custom pci_dss_* policies will be grouped", file=sys.stderr)

    period = len(scans) > 1 or any(pathlib.Path(p).is_dir() for p in a.results)
    if period:
        if a.html:
            write_period_html(scans, a.group, mapping, a.min_severity, a.html)
        if a.summary or a.junit or a.codequality or a.markdown or a.fail_on_match:
            print("note: scan outputs use the latest result only", file=sys.stderr)
    scan = scans[-1]
    failed = failed_findings(scan, a.min_severity)
    if a.summary:
        write_summary(scan, failed, a.min_severity)
    if a.junit:
        write_junit(scan, a.min_severity, a.junit)
    if a.codequality:
        write_codequality(failed, a.codequality)
    if a.markdown:
        write_markdown(scan, failed, a.group, mapping, a.markdown)
    if a.html and not period:
        write_scan_html(scan, failed, a.group, mapping, a.html)
    for path in (a.junit, a.codequality, a.markdown, a.html):
        if path:
            print(f"wrote {path}", file=sys.stderr)
    return 1 if a.fail_on_match and failed else 0


if __name__ == "__main__":
    sys.exit(main())
