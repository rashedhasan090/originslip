import argparse
import sys

from . import __version__, scan, test_pattern, to_json, to_md, to_text, ENGINES

ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


def main(argv=None):
    p = argparse.ArgumentParser(prog="originslip", description="Find CORS origin checks that attacker-registered origins slip past.")
    p.add_argument("paths", nargs="*", help="files or directories (nginx .conf, .py, .js/.ts)")
    p.add_argument("--regex", help="test one origin regex directly instead of scanning files")
    p.add_argument("--engine", choices=ENGINES, default="search", help="matching semantics for --regex (default search)")
    p.add_argument("-i", "--ignorecase", action="store_true", help="case-insensitive --regex")
    p.add_argument("--domain", action="append", help="intended domain (repeatable); overrides inference")
    p.add_argument("--format", choices=("text", "json", "md"), default="text")
    p.add_argument("--fail-on", choices=("high", "medium", "low", "never"), default="high")
    p.add_argument("--version", action="version", version="originslip " + __version__)
    a = p.parse_args(argv)
    if a.regex:
        checks, findings = 1, test_pattern(a.regex, a.engine, a.domain, a.ignorecase)
    elif a.paths:
        checks, findings = scan(a.paths, a.domain)
    else:
        p.error("give paths to scan or --regex")
    out = {"json": to_json, "md": to_md}.get(a.format, to_text)(checks, findings)
    print(out)
    if a.fail_on != "never" and any(ORDER[f.severity] >= ORDER[a.fail_on] for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
