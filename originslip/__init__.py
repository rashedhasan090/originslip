"""originslip: find CORS origin checks that attacker-registered origins slip past.

Reads nginx configs, Python (Django, Flask, FastAPI/Starlette) and JS/TS (Express cors,
hand-rolled checks) offline. For every origin regex or string check it infers the
intended domains, synthesizes concrete attacker origins, and replays each one under the
matching semantics of the engine that will run it (search, match or fullmatch).
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field, asdict

__version__ = "0.1.0"

ENGINES = ("search", "match", "fullmatch")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
EXTS = {".conf", ".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}
TWO_PART = {"co", "com", "org", "net", "ac", "gov", "edu"}
ATTACKER = "attacker-site.net"
BT = chr(96)


@dataclass
class Check:
    file: str
    line: int
    kind: str          # regex | endswith | startswith | contains | literal
    pattern: str
    engine: str        # search | match | fullmatch | string
    framework: str
    flags: int = 0


@dataclass
class Finding:
    file: str
    line: int
    framework: str
    kind: str
    pattern: str
    engine: str
    severity: str
    rule: str
    message: str
    bypasses: list = field(default_factory=list)
    intended: list = field(default_factory=list)


def registrable(host: str) -> str:
    host = host.lower().strip(".").split(":")[0]
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in TWO_PART:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


_HOST_TOKEN = re.compile(r"[A-Za-z0-9-]+(?:(?:\\\.|\.)[A-Za-z0-9-]+)+")


def intended_domains(pattern: str) -> list:
    """Literal host names that a regex or string check is meant to allow."""
    out = []
    for tok in _HOST_TOKEN.findall(pattern):
        host = tok.replace("\\.", ".").lower()
        labels = host.split(".")
        if not labels[-1].isalpha() or len(labels[-1]) < 2:
            continue
        if host not in out:
            out.append(host)
    alt = r"\(((?:[A-Za-z0-9-]+\|)+[A-Za-z0-9-]+)\)((?:\\\.|\.)[A-Za-z0-9-]+(?:(?:\\\.|\.)[A-Za-z0-9-]+)+)"
    for m in re.finditer(alt, pattern):
        tail = m.group(2).replace("\\.", ".").lower()
        for a in m.group(1).split("|"):
            host = a.lower() + tail
            if host not in out:
                out.append(host)
    return out


def candidate_origins(domains: list) -> list:
    """Concrete attacker-controlled origins, each with a short label."""
    cands = [("unrelated host", "https://" + ATTACKER), ("null origin", "null")]
    for d in domains:
        first = d.split(".")[0]
        cands += [
            ("no dot boundary before domain", "https://evil" + d),
            ("no dot boundary before domain", "https://" + first + "-" + d),
            ("missing end anchor", "https://" + d + "." + ATTACKER),
            ("missing end anchor", "https://" + d + "-" + ATTACKER),
            ("missing end anchor", "https://www." + d + "." + ATTACKER),
        ]
        labels = d.split(".")
        for i in range(len(labels) - 1):
            swapped = ".".join(labels[:i] + [labels[i] + "x" + labels[i + 1]] + labels[i + 2:])
            cands.append(("unescaped dot", "https://" + swapped))
            cands.append(("unescaped dot", "https://" + swapped + "." + ATTACKER))
    seen, uniq = set(), []
    for label, o in cands:
        if o not in seen:
            seen.add(o)
            uniq.append((label, o))
    return uniq


def host_of(origin: str) -> str:
    if "://" not in origin:
        return ""
    return origin.split("://", 1)[1].split(":")[0].lower()


def run_engine(rx, engine: str, origin: str) -> bool:
    return bool(getattr(rx, engine)(origin))


def js_to_py(src: str) -> str:
    return re.sub(r"\(\?<([A-Za-z_]\w*)>", r"(?P<\1>", src).replace("\\/", "/")


def string_check(kind: str, lit: str, origin: str) -> bool:
    o, l = origin.lower(), lit.lower()
    if kind == "endswith":
        return o.endswith(l)
    if kind == "startswith":
        return o.startswith(l)
    return l in o


def analyze_check(c: Check, domains_override=None, credentials=False) -> list:
    findings = []
    doms = list(domains_override or intended_domains(c.pattern))
    if c.kind == "literal":
        if c.pattern.strip().lower() == "null":
            sev = "high" if credentials else "medium"
            findings.append(_mk(c, sev, "null-allowed", "origin 'null' is allowlisted; sandboxed iframes and file: pages send it, so any site can obtain it", ["null"], doms))
        return findings
    good = {registrable(d) for d in doms}
    if c.kind == "regex":
        try:
            rx = re.compile(c.pattern, c.flags)
        except re.error as e:
            return [_mk(c, "info", "unparsable", "regex does not compile under Python re: %s" % e, [], doms)]
        test = lambda o: run_engine(rx, c.engine, o)
    else:
        test = lambda o: string_check(c.kind, c.pattern, o)
    by_rule = {}
    for label, origin in candidate_origins(doms):
        if not test(origin):
            continue
        h = host_of(origin)
        if origin == "null" or not doms or registrable(h) not in good:
            by_rule.setdefault(label, []).append(origin)
    if "unrelated host" in by_rule:
        by_rule = {k: v for k, v in by_rule.items() if k in ("unrelated host", "null origin")}
    for label, origins in by_rule.items():
        if label == "unrelated host":
            msg = "check accepts an unrelated host; the pattern allows any origin"
        elif label == "null origin":
            msg = "the literal origin 'null' passes; sandboxed iframes can send it from any site"
        else:
            msg = "%s: an attacker can register an origin that passes under %s" % (label, c.engine)
        sev = "high" if credentials or label != "null origin" else "medium"
        findings.append(_mk(c, sev, label.replace(" ", "-"), msg, origins, doms))
    if not by_rule:
        for d in doms:
            if test("http://" + d):
                findings.append(_mk(c, "low", "plain-http", "plain http://%s passes; a network attacker who controls that origin can read credentialed responses" % d, ["http://" + d], doms))
                break
    if c.kind == "regex" and not doms and not findings:
        findings.append(_mk(c, "info", "no-domain", "no literal host found; pass --domain to test this pattern", [], doms))
    return findings


def _mk(c, sev, rule, msg, bypasses, doms):
    return Finding(c.file, c.line, c.framework, c.kind, c.pattern, c.engine, sev, rule, msg, bypasses[:4], doms)


# ---------------------------------------------------------------- extraction

_STR = r"""(?:r|u|f|b)?(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)')"""
_CRED = re.compile(r"(Access-Control-Allow-Credentials[\"']?\s*[:,]?\s*[\"']?\s*true|CORS_ALLOW_CREDENTIALS\s*=\s*True|supports_credentials\s*=\s*True|allow_credentials\s*=\s*True|credentials\s*:\s*true)", re.I)


def _pystr(raw: str, is_raw: bool) -> str:
    return raw if is_raw else raw.encode("utf-8").decode("unicode_escape")


def _lineno(text, idx):
    return text.count("\n", 0, idx) + 1


def extract_nginx(path, text):
    out = []
    for m in re.finditer(r"\$http_origin\s*(~\*?)\s*(\"[^\"]*\"|'[^']*'|[^\s)]+)", text):
        pat = m.group(2).strip("\"'")
        out.append(Check(path, _lineno(text, m.start()), "regex", pat, "search", "nginx", re.I if m.group(1) == "~*" else 0))
    for mm in re.finditer(r"map\s+\$http_origin\s+\$\w+\s*\{([^}]*)\}", text):
        body_start = mm.start(1)
        for em in re.finditer(r"^\s*(~\*?)(\"[^\"]*\"|'[^']*'|\S+)\s+\S+;", mm.group(1), re.M):
            pat = em.group(2).strip("\"'")
            out.append(Check(path, _lineno(text, body_start + em.start(2)), "regex", pat, "search", "nginx map", re.I if em.group(1) == "~*" else 0))
    return out


def _py_values(text, start):
    """(raw, is_raw, abs_index) for strings in a Python list literal or single string at start."""
    seg = text[start:]
    if seg.lstrip().startswith(("[", "(")):
        depth, end = 0, len(seg) - 1
        for i, ch in enumerate(seg):
            if ch in "[(":
                depth += 1
            elif ch in "])":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        seg = seg[: end + 1]
    else:
        seg = seg.split("\n", 1)[0]
    res = []
    for m in re.finditer(r"(r|R)?(?:\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)')", seg):
        raw = m.group(2) if m.group(2) is not None else m.group(3)
        res.append((raw, bool(m.group(1)), start + m.start()))
    return res


def extract_python(path, text):
    out = []
    specs = [
        (r"CORS_(?:ALLOWED_ORIGIN_REGEXES|ORIGIN_REGEX_WHITELIST)\s*=\s*", "match", "django-cors-headers"),
        (r"allow_origin_regex\s*=\s*", "fullmatch", "starlette/fastapi"),
    ]
    for rx, engine, fw in specs:
        for m in re.finditer(rx, text):
            for raw, isr, idx in _py_values(text, m.end()):
                out.append(Check(path, _lineno(text, idx), "regex", _pystr(raw, isr), engine, fw))
    for m in re.finditer(r"(?:CORS\s*\(|cross_origin\s*\()[^)]*?origins\s*=\s*", text, re.S):
        for raw, isr, idx in _py_values(text, m.end()):
            val = _pystr(raw, isr)
            if val.strip().lower() == "null":
                out.append(Check(path, _lineno(text, idx), "literal", val, "string", "flask-cors"))
            elif re.search(r"[\\^$*+?()\[\]|]", val):
                out.append(Check(path, _lineno(text, idx), "regex", val, "match", "flask-cors", re.I))
    for m in re.finditer(r"CORS_ALLOWED_ORIGINS\s*=\s*", text):
        for raw, isr, idx in _py_values(text, m.end()):
            if raw.strip().lower() == "null":
                out.append(Check(path, _lineno(text, idx), "literal", raw, "string", "django-cors-headers"))
    out += _string_checks(path, text, "python")
    return out


_JSRX = re.compile(r"/((?:[^/\\\n]|\\.)+)/([gimsuy]*)")


def extract_js(path, text):
    out = []
    for m in re.finditer(r"\borigin\s*:\s*", text):
        seg = text[m.end():]
        if seg.startswith("["):
            depth = 0
            for i, ch in enumerate(seg):
                depth += ch == "["
                depth -= ch == "]"
                if depth == 0:
                    seg = seg[: i + 1]
                    break
        else:
            seg = seg.split("\n", 1)[0]
            if not seg.startswith("/"):
                seg = re.split(r"[,}]", seg, 1)[0]
        for rm in _JSRX.finditer(seg):
            if seg.startswith(("http", "'", '"')) and rm.start() > 0 and seg[rm.start() - 1] == ":":
                continue
            flags = re.I if "i" in rm.group(2) else 0
            out.append(Check(path, _lineno(text, m.end() + rm.start()), "regex", js_to_py(rm.group(1)), "search", "express cors", flags))
        for sm in re.finditer(r"""["']null["']""", seg):
            out.append(Check(path, _lineno(text, m.end() + sm.start()), "literal", "null", "string", "express cors"))
    q = "[\"'" + BT + "]"
    for m in re.finditer(r"new\s+RegExp\(\s*(" + q + r")((?:(?!\1)[^\\]|\\.)*)\1\s*(?:,\s*[\"']([a-z]*)[\"'])?", text):
        ctx = text[max(0, m.start() - 300): m.end() + 300]
        if re.search(r"origin", ctx, re.I):
            src = m.group(2).replace("\\\\", "\\")
            out.append(Check(path, _lineno(text, m.start()), "regex", js_to_py(src), "search", "js RegExp", re.I if "i" in (m.group(3) or "") else 0))
    for m in re.finditer(r"/((?:[^/\\\n*]|\\.)(?:[^/\\\n]|\\.)*)/([gimsuy]*)\.test\(\s*(?:req\.headers\.origin|origin|req\.get\(['\"]origin['\"]\))", text, re.I):
        out.append(Check(path, _lineno(text, m.start()), "regex", js_to_py(m.group(1)), "search", "js regex.test", re.I if "i" in m.group(2) else 0))
    out += _string_checks(path, text, "js")
    return out


def _string_checks(path, text, lang):
    out = []
    pre = r"origin\w*(?:\)|\]|['\"]\])?\s*\.\s*"
    pats = [
        (pre + r"(endsWith|endswith)\(\s*" + _STR, "endswith"),
        (pre + r"(startsWith|startswith)\(\s*" + _STR, "startswith"),
        (pre + r"(includes|indexOf|find|__contains__)\(\s*" + _STR, "contains"),
    ]
    for rx, kind in pats:
        for m in re.finditer(rx, text, re.I):
            lit = m.group(2) if m.group(2) is not None else m.group(3)
            if not intended_domains(lit):
                continue
            out.append(Check(path, _lineno(text, m.start()), kind, lit, "string", lang + " string check"))
    if lang == "python":
        for m in re.finditer(_STR + r"\s+in\s+(?:request\.)?\w*origin\w*", text, re.I):
            lit = m.group(1) if m.group(1) is not None else m.group(2)
            if intended_domains(lit):
                out.append(Check(path, _lineno(text, m.start()), "contains", lit, "string", "python string check"))
    return out


def extract(path, text):
    ext = os.path.splitext(path)[1].lower()
    if ext == ".py":
        return extract_python(path, text)
    if ext in (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"):
        return extract_js(path, text)
    if ext == ".conf" or "nginx" in os.path.basename(path):
        return extract_nginx(path, text)
    return []


def iter_files(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for f in sorted(files):
                    if os.path.splitext(f)[1].lower() in EXTS or "nginx" in f:
                        yield os.path.join(root, f)
        else:
            yield p


def scan(paths, domains=None):
    findings, checks = [], 0
    for fp in iter_files(paths):
        try:
            with open(fp, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        cred = bool(_CRED.search(text))
        for c in extract(fp, text):
            checks += 1
            findings += analyze_check(c, domains, cred)
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    findings.sort(key=lambda f: (order[f.severity], f.file, f.line))
    return checks, findings


def test_pattern(pattern, engine="search", domains=None, ignorecase=False):
    c = Check("<cli>", 0, "regex", pattern, engine, "cli", re.I if ignorecase else 0)
    return analyze_check(c, domains)


def to_json(checks, findings):
    return json.dumps({"version": __version__, "checks": checks, "findings": [asdict(f) for f in findings]}, indent=2)


def to_text(checks, findings):
    lines = []
    for f in findings:
        lines.append("%s:%d [%s] %s (%s, %s)" % (f.file, f.line, f.severity.upper(), f.rule, f.framework, f.engine))
        lines.append("    pattern : %s" % f.pattern)
        lines.append("    %s" % f.message)
        for b in f.bypasses:
            lines.append("    passes  : %s" % b)
    sev = {}
    for f in findings:
        sev[f.severity] = sev.get(f.severity, 0) + 1
    lines.append("%d origin checks, %d findings %s" % (checks, len(findings), json.dumps(sev, sort_keys=True)))
    return "\n".join(lines)


def to_md(checks, findings):
    rows = ["| Location | Severity | Rule | Engine | Pattern | Passing attacker origin |", "|---|---|---|---|---|---|"]
    for f in findings:
        pat = f.pattern.replace("|", "\\|")
        rows.append("| %s:%d | %s | %s | %s | %s | %s |" % (f.file, f.line, f.severity, f.rule, f.engine, BT + pat + BT, ", ".join(f.bypasses) or "-"))
    rows.append("")
    rows.append("%d origin checks, %d findings" % (checks, len(findings)))
    return "\n".join(rows)
