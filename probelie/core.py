"""Extract health checks / probes and decide whether they can actually fail."""
import json
import os
import re
import shlex

SEV_RANK = {"low": 1, "medium": 2, "high": 3}

RULES = {
    "PL001": ("high", "failure masked: exit status is forced to success"),
    "PL002": ("high", "curl without --fail exits 0 on HTTP 4xx/5xx"),
    "PL003": ("medium", "pipeline status comes from a passthrough stage, not the check"),
    "PL004": ("high", "probe command is trivially true"),
    "PL005": ("high", "ps|grep matches its own process, so it always succeeds"),
    "PL006": ("low", "health check explicitly disabled"),
    "PL007": ("low", "shallow probe: only checks a port or a file exists"),
    "PL009": ("high", "exec form with whole command in one element (always fails to start)"),
    "PL010": ("high", "shell operator in exec form is passed as a literal argument"),
}

TRIVIAL = {"true", ":", "/bin/true", "/usr/bin/true", "echo", "printf"}
PASSTHRU = {"cat", "tee", "head", "tail", "wc", "sort", "uniq", "true", ":", "echo", "tr", "cut", "xargs"}
SHELLS = {"sh", "bash", "/bin/sh", "/bin/bash", "ash", "/bin/ash", "dash", "zsh"}
OPS = {"||", "&&", ";", "|", "&", ";;", "|&"}
CURL_FAIL = {"-f", "--fail", "--fail-with-body"}


class Probe:
    def __init__(self, path, line, kind, form, cmd=None, argv=None, disabled=False):
        self.path, self.line, self.kind, self.form = path, line, kind, form
        self.cmd, self.argv, self.disabled = cmd, argv, disabled

    def text(self):
        if self.disabled:
            return "(disabled)"
        return self.cmd if self.cmd is not None else json.dumps(self.argv)


def finding(probe, rule, detail):
    sev, title = RULES[rule]
    return {"path": probe.path, "line": probe.line, "kind": probe.kind, "rule": rule,
            "severity": sev, "title": title, "detail": detail, "probe": probe.text()}


# ---------------------------------------------------------------- shell analysis
def tokenize(cmd):
    lex = shlex.shlex(cmd, posix=True, punctuation_chars=";&|")
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        return list(lex)
    except ValueError:
        return cmd.split()


def split_lists(tokens):
    """Return list of (op_before, pipeline) where pipeline is list of commands (token lists)."""
    out, cur_pipe, cur_cmd, op = [], [], [], None
    for t in tokens:
        if t == "|" or t == "|&":
            cur_pipe.append(cur_cmd)
            cur_cmd = []
        elif t in OPS:
            cur_pipe.append(cur_cmd)
            out.append((op, cur_pipe))
            cur_pipe, cur_cmd, op = [], [], t
        else:
            cur_cmd.append(t)
    cur_pipe.append(cur_cmd)
    out.append((op, cur_pipe))
    return [(o, [c for c in p if c]) for o, p in out if any(p)]


def strip_prefix(cmd):
    """Drop env assignments and wrappers like timeout/exec/command."""
    i = 0
    while i < len(cmd) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", cmd[i]):
        i += 1
    cmd = cmd[i:]
    while cmd and cmd[0] in ("exec", "command", "nice", "nohup"):
        cmd = cmd[1:]
    if cmd and cmd[0] == "timeout":
        j = 1
        while j < len(cmd) and cmd[j].startswith("-"):
            j += 1
        cmd = cmd[j + 1:]
    return cmd


def base(cmd):
    return os.path.basename(cmd[0]) if cmd else ""


def is_trivial(cmd):
    cmd = strip_prefix(cmd)
    if not cmd:
        return False
    b = base(cmd)
    if b in TRIVIAL or cmd[0] in TRIVIAL:
        return True
    if b in ("exit", "return") and len(cmd) >= 2 and cmd[1] == "0":
        return True
    if b in ("ls", "pwd", "whoami", "date", "id", "hostname", "sleep"):
        return True
    if b in ("test", "[") and cmd[1:] in (["-d", "/"], ["-d", "/", "]"], ["1"], ["1", "]"], ["-e", "/"], ["-e", "/", "]"]):
        return True
    return False


def has_pipefail(tokens):
    s = " ".join(tokens)
    return "pipefail" in s


def analyze_shell(probe, cmd, wrapped=False):
    res = []
    tokens = tokenize(cmd)
    lists = split_lists(tokens)
    if not lists:
        return res
    all_cmds = [c for _, p in lists for c in p]
    if all(is_trivial(c) for c in all_cmds):
        return [finding(probe, "PL004", "every stage of %r always succeeds" % cmd)]
    # PL001: final status forced to success
    op, last_pipe = lists[-1]
    if last_pipe and is_trivial(last_pipe[-1]) and op in ("||", ";", "&"):
        what = " ".join(last_pipe[-1])
        res.append(finding(probe, "PL001", "'%s %s' runs last and returns 0 whatever the check did" % (op, what)))
    # look at every pipeline
    pipefail = has_pipefail(tokens)
    for idx, (op_before, pipe) in enumerate(lists):
        stripped = [strip_prefix(c) for c in pipe]
        bases = [base(c) for c in stripped]
        # PL005 ps | grep foo
        if "ps" in bases:
            for c in stripped[bases.index("ps") + 1:]:
                if base(c) in ("grep", "egrep", "fgrep"):
                    pats = [a for a in c[1:] if not a.startswith("-")]
                    if not pats:
                        continue
                    if "grep" in pipe_text(stripped) and has_grep_v_grep(stripped):
                        continue
                    if "[" in pats[0]:
                        continue
                    res.append(finding(probe, "PL005", "grep %r also matches the probe's own command line" % pats[0]))
                    break
        # PL002 curl without fail
        for pos, c in enumerate(stripped):
            if base(c) == "curl":
                flags = set()
                for a in c[1:]:
                    if a.startswith("--"):
                        flags.add(a.split("=")[0])
                    elif a.startswith("-") and len(a) > 1:
                        flags.update("-" + ch for ch in a[1:])
                if flags & CURL_FAIL:
                    continue
                later = bases[pos + 1:]
                if any(b in ("grep", "egrep", "jq", "test", "[") for b in later):
                    continue
                res.append(finding(probe, "PL002", "add -f/--fail (or check the status code) so a 500 fails the probe"))
        # PL003 passthrough last stage
        if len(stripped) >= 2 and not pipefail and bases[-1] in PASSTHRU:
            res.append(finding(probe, "PL003", "status of '%s' is the status of '%s', not of '%s'"
                               % (pipe_text(stripped), bases[-1], bases[0])))
    # PL007 shallow
    if len(all_cmds) == 1:
        c = strip_prefix(all_cmds[0])
        b = base(c)
        if b in ("nc", "ncat") and "-z" in c:
            res.append(finding(probe, "PL007", "port open is not the same as the service answering"))
        elif b in ("test", "[") and len(c) > 1 and c[1] in ("-f", "-e", "-S", "-p"):
            res.append(finding(probe, "PL007", "a file existing says little about health"))
    return res


def pipe_text(stripped):
    return " | ".join(" ".join(c) for c in stripped)


def has_grep_v_grep(stripped):
    for c in stripped:
        if base(c) == "grep" and "-v" in c and "grep" in c:
            return True
    return False


def analyze_exec(probe, argv):
    if not argv:
        return [finding(probe, "PL009", "empty exec form")]
    argv = [str(a) for a in argv]
    head = argv[0]
    if head in ("CMD-SHELL",):
        return analyze_shell(probe, " ".join(argv[1:]))
    if head == "NONE":
        return [finding(probe, "PL006", "test: [\"NONE\"]")]
    if head == "CMD":
        argv = argv[1:]
        if not argv:
            return [finding(probe, "PL009", "CMD with no program")]
    if os.path.basename(argv[0]) in SHELLS and len(argv) >= 3 and argv[1] in ("-c", "-ec", "-ce", "-lc"):
        return analyze_shell(probe, argv[2], wrapped=True)
    if " " in argv[0].strip():
        return [finding(probe, "PL009", "program name %r contains spaces; split it or use CMD-SHELL" % argv[0])]
    ops = [a for a in argv if a in OPS]
    if ops:
        return [finding(probe, "PL010", "%r reaches %s as an argument; no shell is involved"
                        % (ops[0], os.path.basename(argv[0])))]
    return analyze_shell(probe, " ".join(shlex.quote(a) for a in argv))


def analyze(probe):
    if probe.disabled:
        return [finding(probe, "PL006", "no health signal at all for this service")]
    if probe.argv is not None:
        return analyze_exec(probe, probe.argv)
    return analyze_shell(probe, probe.cmd)


# ---------------------------------------------------------------- extractors
def parse_dockerfile(path, text):
    probes = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        start = i
        line = lines[i]
        buf = line
        while buf.rstrip().endswith("\\") and i + 1 < len(lines):
            i += 1
            buf = buf.rstrip()[:-1] + " " + lines[i].strip()
        i += 1
        m = re.match(r"^\s*HEALTHCHECK\b(.*)$", buf, re.I)
        if not m:
            continue
        rest = m.group(1).strip()
        if re.match(r"^NONE\b", rest, re.I):
            probes.append(Probe(path, start + 1, "dockerfile", "none", disabled=True))
            continue
        rest = re.sub(r"^(--[a-z-]+=\S+\s+)*", "", rest)
        m2 = re.match(r"^CMD\s+(.*)$", rest, re.I | re.S)
        if not m2:
            continue
        body = m2.group(1).strip()
        if body.startswith("["):
            try:
                argv = json.loads(body)
                probes.append(Probe(path, start + 1, "dockerfile", "exec", argv=["CMD"] + argv))
                continue
            except ValueError:
                pass
        probes.append(Probe(path, start + 1, "dockerfile", "shell", cmd=body))
    return probes


def _indent(s):
    return len(s) - len(s.lstrip(" "))


def _scalar(v):
    v = v.strip()
    if v.startswith("#"):
        return ""
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return re.sub(r"\s+#.*$", "", v)


def _flow_list(v):
    v = v.strip()
    try:
        return [str(x) for x in json.loads(v)]
    except ValueError:
        pass
    inner = v.strip()[1:-1]
    try:
        lex = shlex.shlex(inner, posix=True)
        lex.whitespace = ","
        lex.whitespace_split = True
        return [x.strip() for x in lex if x.strip()]
    except ValueError:
        return [x.strip().strip("'\"") for x in inner.split(",")]


def _read_value(lines, i, key_indent, inline):
    """Read a YAML value that starts after 'key:' on line i. Returns (value, next_i).
    value is str, list or None."""
    inline = inline.strip()
    if inline and not inline.startswith("#") and inline not in ("|", ">", "|-", ">-"):
        if inline.startswith("["):
            buf, j = inline, i
            while buf.count("[") > buf.count("]") and j + 1 < len(lines):
                j += 1
                buf += " " + lines[j].strip()
            return _flow_list(buf), j + 1
        return _scalar(inline), i + 1
    j = i + 1
    items, block = [], []
    while j < len(lines):
        ln = lines[j]
        if not ln.strip() or ln.strip().startswith("#"):
            j += 1
            continue
        if _indent(ln) <= key_indent and not ln.lstrip().startswith("- "):
            break
        if _indent(ln) < key_indent:
            break
        s = ln.strip()
        if inline in ("|", ">", "|-", ">-"):
            block.append(s)
        elif s.startswith("- "):
            items.append(_scalar(s[2:]))
        elif s == "-":
            pass
        else:
            break
        j += 1
    if block:
        return (" ".join(block) if inline.startswith(">") else "\n".join(block)), j
    return (items if items else None), j


def parse_yaml_probes(path, text):
    lines = text.splitlines()
    probes = []
    for i, ln in enumerate(lines):
        m = re.match(r"^(\s*)(-\s+)?(healthcheck|livenessProbe|readinessProbe|startupProbe)\s*:\s*(.*)$", ln)
        if not m:
            continue
        key = m.group(3)
        ind = _indent(ln) + (len(m.group(2)) if m.group(2) else 0)
        # scan the child block
        j = i + 1
        child = []
        while j < len(lines):
            l2 = lines[j]
            if l2.strip() and not l2.strip().startswith("#") and _indent(l2) <= ind:
                break
            child.append(j)
            j += 1
        kind = "compose" if key == "healthcheck" else "k8s:" + key
        if key == "healthcheck":
            for k in child:
                m2 = re.match(r"^(\s*)(test|disable)\s*:\s*(.*)$", lines[k])
                if not m2:
                    continue
                if m2.group(2) == "disable":
                    if _scalar(m2.group(3)).lower() == "true":
                        probes.append(Probe(path, k + 1, kind, "none", disabled=True))
                    continue
                val, _ = _read_value(lines, k, _indent(lines[k]), m2.group(3))
                if isinstance(val, list):
                    probes.append(Probe(path, k + 1, kind, "exec", argv=val))
                elif val:
                    probes.append(Probe(path, k + 1, kind, "shell", cmd=val))
        else:
            for k in child:
                m2 = re.match(r"^(\s*)command\s*:\s*(.*)$", lines[k])
                if not m2:
                    continue
                val, _ = _read_value(lines, k, _indent(lines[k]), m2.group(2))
                if isinstance(val, list):
                    # k8s exec never goes through a shell unless argv says so
                    probes.append(Probe(path, k + 1, kind, "exec", argv=["CMD"] + val))
                elif val:
                    probes.append(Probe(path, k + 1, kind, "exec", argv=["CMD", val]))
    return probes


def detect_kind(path, text):
    name = os.path.basename(path).lower()
    if "dockerfile" in name or name.endswith(".dockerfile") or name == "containerfile":
        return "dockerfile"
    if name.endswith((".yml", ".yaml")):
        return "yaml"
    if re.search(r"^\s*HEALTHCHECK\b", text, re.M | re.I):
        return "dockerfile"
    return None


def scan_file(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return [], []
    kind = detect_kind(path, text)
    if kind == "dockerfile":
        probes = parse_dockerfile(path, text)
    elif kind == "yaml":
        probes = parse_yaml_probes(path, text)
    else:
        probes = []
    findings = []
    for p in probes:
        findings.extend(analyze(p))
    return probes, findings


SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "vendor"}


def iter_files(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for f in sorted(files):
                    fp = os.path.join(root, f)
                    low = f.lower()
                    if "dockerfile" in low or low == "containerfile" or low.endswith((".yml", ".yaml")):
                        yield fp
        else:
            yield p


def scan(paths):
    probes, findings = [], []
    for f in iter_files(paths):
        p, fs = scan_file(f)
        probes.extend(p)
        findings.extend(fs)
    return probes, findings
