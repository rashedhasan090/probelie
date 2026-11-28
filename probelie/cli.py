import argparse
import json
import sys

from . import __version__
from .core import RULES, SEV_RANK, scan


def render_text(probes, findings):
    out = []
    for f in findings:
        out.append("%s:%d [%s] %s %s" % (f["path"], f["line"], f["severity"].upper(), f["rule"], f["title"]))
        out.append("    probe: %s" % f["probe"])
        out.append("    why:   %s" % f["detail"])
    bad = {(f["path"], f["line"]) for f in findings if f["severity"] in ("high", "medium")}
    out.append("")
    out.append("%d probe(s) scanned, %d finding(s), %d probe(s) that cannot report health honestly"
               % (len(probes), len(findings), len(bad)))
    return "\n".join(out)


def render_md(probes, findings):
    out = ["# probelie report", "",
           "%d probe(s) scanned, %d finding(s)." % (len(probes), len(findings)), ""]
    if findings:
        out += ["| Location | Kind | Severity | Rule | Issue | Probe |", "|---|---|---|---|---|---|"]
        for f in findings:
            probe = f["probe"].replace("|", "\\|").replace("\n", " ")
            out.append("| `%s:%d` | %s | %s | %s | %s | `%s` |" % (
                f["path"], f["line"], f["kind"], f["severity"], f["rule"], f["detail"].replace("|", "\\|"), probe))
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="probelie",
                                 description="Find Docker/Compose/Kubernetes health checks and probes that cannot fail.")
    ap.add_argument("paths", nargs="*", default=["."], help="files or directories (default: .)")
    ap.add_argument("--format", choices=["text", "json", "md"], default="text")
    ap.add_argument("--fail-on", choices=["low", "medium", "high", "none"], default="none",
                    help="exit 1 if any finding at or above this severity")
    ap.add_argument("--ignore", action="append", default=[], help="rule id to ignore (repeatable)")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--version", action="version", version="probelie " + __version__)
    a = ap.parse_args(argv)
    if a.list_rules:
        for rid, (sev, title) in sorted(RULES.items()):
            print("%s  %-6s  %s" % (rid, sev, title))
        return 0
    probes, findings = scan(a.paths)
    findings = [f for f in findings if f["rule"] not in set(a.ignore)]
    if a.format == "json":
        print(json.dumps({"version": __version__, "probes": len(probes), "findings": findings}, indent=2))
    elif a.format == "md":
        print(render_md(probes, findings))
    else:
        print(render_text(probes, findings))
    if a.fail_on != "none":
        th = SEV_RANK[a.fail_on]
        if any(SEV_RANK[f["severity"]] >= th for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
