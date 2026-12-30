# originslip

Find CORS origin checks that an attacker-registered origin slips past, offline, with the exact origin that gets through.

```
$ originslip examples/nginx
examples/nginx/cors.conf:6 [HIGH] no-dot-boundary-before-domain (nginx, search)
    pattern : ^https://.*example\.com$
    passes  : https://evilexample.com
examples/nginx/cors.conf:14 [HIGH] missing-end-anchor (nginx map, search)
    pattern : ^https://(www|app)\.example\.com
    passes  : https://www.example.com.attacker-site.net
```

## What is new here

Origin allowlists are usually a regex or a string check written once and never tested with hostile input. Generic CORS scanners probe live endpoints; generic regex linters do not know what a hostname is. originslip sits between them:

1. **Reads the checks where they live.** nginx `if ($http_origin ~* ...)` and `map $http_origin` blocks, Django `CORS_ALLOWED_ORIGIN_REGEXES` / `CORS_ALLOWED_ORIGINS`, FastAPI/Starlette `allow_origin_regex`, flask-cors `origins=`, Express `cors({ origin: /re/ })`, `new RegExp(...)` and `/re/.test(origin)` near an origin, and hand-rolled `origin.endsWith(...)`, `startsWith`, `includes`, `indexOf` and Python `"x" in origin`.
2. **Infers the intended domains** from the literal hosts in the pattern (including `(www|app)\.example\.com` alternations), so you do not have to configure anything.
3. **Synthesizes concrete attacker origins** an outsider can actually register: `evilexample.com` (no dot boundary), `example.com.attacker-site.net` (missing end anchor), `apixexample.com` (unescaped dot), an unrelated host, and `null`.
4. **Replays them under the engine that will run the check.** nginx and Express use *search*, Django and flask-cors use *match* (start-anchored), Starlette uses *fullmatch*. The same regex `https://(.*\.)?example\.org` is a bypass in Django and safe in FastAPI, and originslip reports exactly that.
5. A finding only counts when the passing origin's registrable domain (eTLD+1, with `co.uk`-style handling) is not one of yours. Files that also enable credentials (`Access-Control-Allow-Credentials true`, `CORS_ALLOW_CREDENTIALS = True`, `credentials: true`, ...) raise severity to high.

## Install

Python 3.8+, standard library only.

```bash
git clone https://github.com/rashedhasan090/originslip
cd originslip
pip install .        # or run in place with python -m originslip
```

## Run

```bash
originslip path/to/repo                       # scan nginx/.py/.js/.ts files
originslip --regex '^https://.*example\.com$'  # test one pattern (search semantics)
originslip --regex '^https://(.*\.)?example\.org' --engine match   # Django/flask-cors semantics
originslip src --domain example.com --domain example.org            # say what is yours
originslip . --format json   # or md, for a PR comment
originslip . --fail-on medium   # CI gate; exit 1 when findings at or above the level exist
```

## Rules

| Rule | Example pattern | Passing origin |
|---|---|---|
| no-dot-boundary-before-domain | `^https://.*example\.com$` | `https://evilexample.com` |
| missing-end-anchor | `^https://(www\.)?example\.com` | `https://example.com.attacker-site.net` |
| unescaped-dot | `^https://api.example\.com$` | `https://apixexample.com` |
| unrelated-host | `^https://.*$` | `https://attacker-site.net` |
| null-allowed / null-origin | `CORS_ALLOWED_ORIGINS = ["null"]` | `null` |
| plain-http (low) | `^https?://example\.com$` | `http://example.com` |

## Demo

The `examples/` folder has one vulnerable setup per framework plus a safe one:

```bash
python -m originslip examples --fail-on never
python -m originslip examples/safe        # exit 0, no findings
python -m originslip examples/fastapi     # same regex as Django, safe under fullmatch
```

## Tests

```bash
python -m unittest discover -s tests
```

## Limits

Extraction is pattern based, not a full parser, so checks built across several variables or loaded at runtime are missed. JS regexes are replayed with Python `re`, which matches JS for the constructs used in origin checks. Registrable domains use a small built-in rule, not the full Public Suffix List.

## License

MIT
