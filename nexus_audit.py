#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Alexandre AMBIEHL (Nestate)
# Co-authored with GPT6.3 Astra
"""Verify artifact integrity in Nexus Repository 3.

Run without arguments in a terminal to start the wizard.
Try python3 nexus_audit.py --demo for an offline example.
For CI set NEXUS_URL, NEXUS_USER and NEXUS_PASSWORD, then use --batch.
Set SSL_CERT_FILE to a PEM trust bundle for internal certificates.

Full scans download every selected file and may refresh proxy caches.
Inventory mode only reads metadata. Protect your reports and use an
independently approved baseline to detect changes over time.

Exit codes
  0   Requested operation completed without differences
  1   Differences found
  2   Incomplete scan, cancellation or invalid configuration

Alexandre AMBIEHL (Nestate)  /  Co-authored with GPT6.3 Astra
"""
import argparse
import base64
from collections import Counter, defaultdict
from contextlib import ExitStack
import time
import shutil
import html
from pathlib import Path
import getpass
import hashlib
import http.client
import json
import os
import re
import sys
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request

__version__ = "1.0"
ALGORITHMS = ("sha1", "sha256", "sha384", "sha512")
ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError,
          http.client.HTTPException, RuntimeError)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def now():
    return datetime.now(timezone.utc).isoformat()


def problem(exc):
    if isinstance(exc, HTTPError):
        exc.close()
        return f"HTTP {exc.code}"
    if isinstance(exc, URLError):
        return type(exc.reason).__name__
    if isinstance(exc, RuntimeError):
        return str(exc)
    return type(exc).__name__


class Nexus:
    def __init__(self, base, user, password, timeout):
        self.base = base
        self.timeout = timeout
        self.client = build_opener(NoRedirect())
        self.headers = {"Accept-Encoding": "identity"}
        if user:
            if ":" in user or not user.strip() or not password:
                raise RuntimeError("Missing or invalid username or password")
            token = base64.b64encode(f"{user}:{password}".encode()).decode()
            self.headers["Authorization"] = "Basic " + token

    def get(self, url):
        if not url.startswith(self.base + "/") or any(c.isspace() for c in url):
            raise RuntimeError("Refusing an external or invalid download URL")
        response = self.client.open(Request(url, headers=self.headers), timeout=self.timeout)
        if response.status != 200:
            response.close()
            raise RuntimeError("Incomplete HTTP response")
        return response

    def api(self, endpoint):
        with self.get(self.base + "/service/rest/v1/" + endpoint) as response:
            return json.load(response)

    def assets(self, repo):
        params = {"repository": repo}
        tokens = set()
        while True:
            page = self.api("assets?" + urlencode(params))
            if not isinstance(page["items"], list):
                raise RuntimeError("Invalid asset listing")
            yield from page["items"]
            token = page["continuationToken"]
            if token is None:
                return
            if not isinstance(token, str) or not token or token in tokens:
                raise RuntimeError("Invalid or repeated pagination token")
            tokens.add(token)
            params["continuationToken"] = token

    def digest(self, asset, algorithms):
        hashes = {a: hashlib.new(a) for a in algorithms}
        size = 0
        with self.get(asset["downloadUrl"]) as stream:
            length = stream.headers.get("Content-Length")
            while chunk := stream.read(1024 * 1024):
                size += len(chunk)
                for h in hashes.values():
                    h.update(chunk)
        for expected in (length, asset.get("fileSize")):
            if expected is not None and size != int(expected):
                raise RuntimeError("Downloaded size differs from the advertised size")
        return {a: h.hexdigest() for a, h in hashes.items()}, size


def baseline(path, scope):
    if not path:
        return {}
    result = {}
    end = None
    with open(path, encoding="utf-8") as src:
        header = json.loads(src.readline())
        if header.get("demo"):
            raise RuntimeError("Demo data cannot be used as a baseline")
        if header.get("scope") != scope or header.get("type") != "start":
            raise RuntimeError("Server or repository selection differs from the baseline")
        for line in src:
            row = json.loads(line)
            if end is not None:
                raise RuntimeError("Unexpected data after the summary")
            if row["type"] == "summary":
                end = row
                continue
            if row["type"] != "asset" or row["issues"] or row["changes"]:
                raise RuntimeError("The baseline contains errors or differences")
            key = row["repo"], row["path"]
            value = row["computed"].get("sha256") or row["nexus"]["sha256"]
            if key in result or not re.fullmatch("[a-f0-9]{64}", value):
                raise RuntimeError("Invalid baseline entry")
            result[key] = value
    if (not end or end["exit"] or end.get("errors") or end.get("differences")
            or not result or end["assets"] != len(result)):
        raise RuntimeError("The baseline is empty, incomplete or inconsistent")
    return result


def inspect(client, asset, repo, metadata, reference, compare):
    path = asset["path"]
    key = repo, path
    checks = asset.get("checksum") or {}
    stored = {a: str(checks[a]).lower() for a in ALGORITHMS if checks.get(a)}
    issues, changes = [], []
    row = dict(type="asset", repo=repo, path=path, nexus=stored, computed={},
               issues=issues, changes=changes, lastModified=asset.get("lastModified"),
               size=asset.get("fileSize"))
    if not metadata:
        try:
            row["computed"], row["size"] = client.digest(asset, set(stored) | {"sha256"})
        except ERRORS as exc:
            issues.append(problem(exc))
    for alg, value in stored.items():
        if not re.fullmatch("[0-9a-f]+", value) or len(value) != hashlib.new(alg).digest_size * 2:
            issues.append("INVALID_" + alg)
        if alg in row["computed"] and value != row["computed"][alg]:
            changes.append("MISMATCH_" + alg)
    previous = reference.pop(key, None)
    if compare:
        row["reference_sha256"] = previous
        if not previous:
            changes.append("NEW")
        current = (stored if metadata else row["computed"]).get("sha256")
        if previous and current and previous != current:
            changes.append("CHANGED")
    if "sha256" not in stored and not (previous and "sha256" in row["computed"]):
        issues.append("NO_NEXUS_SHA256")
    return row


TTY = sys.stderr.isatty()
COLOR = TTY and "NO_COLOR" not in os.environ and os.getenv("TERM") != "dumb"
MINT, BLUE, DIM, GOLD = "1;38;5;79", "1;38;5;111", "38;5;245", "1;38;5;215"


def clean(s):
    return "".join(c if c.isprintable() else " " for c in str(s))


def ink(s, code=MINT):
    return f"\033[{code}m{clean(s)}\033[0m" if COLOR else clean(s)


def say(s=""):
    print("  " + s, file=sys.stderr, flush=True)


def width():
    return max(28, min(76, shutil.get_terminal_size().columns - 5))


def heading(index, title):
    say()
    say(ink(index + "  ", BLUE) + ink(title, "1") + "  " + ink("─" * max(1, width()-len(title)-9), DIM))


def ask(label, default="", options=None):
    while True:
        prompt = ink("  › ") + clean(label) + (ink(f" [{default}]", DIM) if default else "") + "  "
        print(prompt, end="", file=sys.stderr, flush=True)
        answer = input().strip() or default
        if not options or answer in options:
            return answer
        say(ink("Choose one of " + " / ".join(options), GOLD))


def banner():
    say()
    say(ink("  ◈   ", MINT) + ink("N E X U S   /   A U D I T", "1") + ink(f"    v{__version__}", BLUE))
    say(ink("      Artifact integrity    ", DIM) + ink("by Alexandre AMBIEHL", "1") + ink("  /  Nestate"))
    say(ink("─" * width(), DIM))


def size(n):
    for unit in ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]:
        if n < 1024:
            break
        n /= 1024
    return f"{n:.1f} {unit}"


class Demo:
    names = ["ansible-raw", "maven-releases", "npm-internal", "docker-hosted"]
    base = "https://demo.invalid"

    def api(self, endpoint):
        return [dict(name=n, type="hosted", format=f) for n, f in
                zip(self.names, ["raw", "maven2", "npm", "docker"])]

    def assets(self, repo):
        index = self.names.index(repo)
        for i in range([48, 96, 72, 32][index]):
            path = ["automation/role-%03d.tar.gz", "fr/demo/core-%03d.jar",
                    "portal/ui-%03d.tgz", "layers/blob-%03d"][index] % i
            check = hashlib.sha256(path.encode()).hexdigest()
            yield dict(repository=repo, path=path, checksum={"sha256": check},
                       fileSize=(i+1)*81271, altered=index in (0, 2) and i == 7)

    def digest(self, asset, algorithms):
        if TTY:
            time.sleep(.013)
        return ({"sha256": "a"*64} if asset["altered"] else asset["checksum"]), asset["fileSize"]


def validate(url):
    p = urlsplit(url)
    return (url.startswith("https://") and p.hostname and p.username is None
            and not p.query and not p.fragment and not any(c.isspace() for c in url))


def wizard(args):
    banner()
    say(ink("1  ", BLUE) + "Connect to Nexus       " + ink("2  ", BLUE) + "Offline demo")
    args.demo = ask("Environment", "1", ("1", "2")) == "2"
    if args.demo:
        args.out = "demo-" + args.out
        return demo(args)
    heading("01", "HTTPS connection")
    while True:
        url = ask("Nexus base URL", args.url or "").rstrip("/")
        try:
            if validate(url):
                break
        except ValueError:
            pass
        say(ink("Example  https://nexus.example.org", GOLD))
    # Never forward an inherited password to a URL entered at a prompt.
    user = ask("Username (leave blank for anonymous access)", args.user or "")
    if not user and ask("Allow anonymous access? (y/n)", "n", ("y", "n")) != "y":
        raise RuntimeError("Connection cancelled")
    secret = getpass.getpass("    Password or token (hidden)  ") if user else ""
    client = Nexus(url, user, secret, args.timeout)
    args.url = url
    say(ink("Loading repositories…", DIM))
    repos = sorted((r for r in client.api("repositories") if r["type"] != "group"),
                   key=lambda r: r["name"])
    if not repos:
        raise RuntimeError("No visible repositories. Check your browse permissions.")
    heading("02", f"Available repositories · {len(repos)} excluding groups")
    for i, r in enumerate(repos, 1):
        say(ink(f"{i:3}  ", BLUE) + clean(r['name']).ljust(33) + ink(f" {r['format']}  /  {r['type']}", DIM))
    while True:
        choice = ask("Repository numbers separated by commas, or * for all", "*")
        if choice == "*":
            args.repo = []
            break
        try:
            ids = sorted(set(int(x) for x in choice.split(",")))
            if ids[0] >= 1 and ids[-1] <= len(repos):
                args.repo = [repos[i-1]["name"] for i in ids]
                break
        except ValueError:
            pass
        say(ink("Invalid selection", GOLD))
    args.selected = args.repo or [r["name"] for r in repos]
    heading("03", "Verification mode")
    say(ink("1  ", BLUE) + "Inventory      ·   Read checksums from the API")
    say(ink("2  ", BLUE) + "Full scan      ·   Stream and hash each file")
    args.metadata_only = ask("Mode", "1", ("1", "2")) == "1"
    args.baseline = ask("Approved JSONL baseline (optional)")
    args.out = os.path.expanduser(ask("JSONL output path", args.out))
    if args.baseline:
        args.baseline = os.path.expanduser(args.baseline)
    heading("04", "Review your selection")
    say(ink(url) + f"   ·   Repositories selected: {len(args.selected)}")
    if not args.metadata_only:
        say(ink("Full scan will download every selected file. Check your bandwidth budget.", GOLD))
    elif not args.baseline:
        say(ink("Inventory only. File contents will not be checked.", GOLD))
    say("An HTML report will be saved alongside the JSONL file.")
    if ask("Start the audit? (y/n)", "y", ("y", "n")) != "y":
        raise RuntimeError("Cancelled. No report was created.")
    return client


def demo(args):
    args.url, args.repo, args.metadata_only, args.baseline = Demo.base, [], False, None
    say(ink("DEMO   /   Simulated artifacts   ·   No network requests", GOLD))
    return Demo()


def label(args):
    if args.metadata_only:
        return "Metadata vs baseline" if args.baseline else "Inventory only"
    return "Full scan with baseline" if args.baseline else "Full scan against Nexus checksums"


def verdict(args, code):
    return ["Inventory complete" if args.metadata_only and not args.baseline else "No differences detected",
            "Findings to review", "Incomplete audit"][code]


class Dashboard:
    def __init__(self, args):
        self.args = args
        self.rows = defaultdict(Counter)
        self.events = []
        self.started = time.monotonic()
        self.last = 0

    def record(self, row):
        if "repo" not in row:
            return
        c = self.rows[row["repo"]]
        c["n"] += int(row["type"] == "asset")
        c["bytes"] += row.get("size", 0) if row.get("computed") else 0
        problems = row.get("issues", []) + row.get("changes", [])
        if "reason" in row:
            problems.append(row["reason"])
        if problems:
            c["flags"] += 1
            if len(self.events) < 100:
                self.events.append((row["repo"], row.get("path", "—"), ", ".join(problems)))

    def progress(self, repo, i, total, done=False):
        if not TTY:
            if not done and not self.rows[repo]["n"]:
                say(ink(f"[{i}/{total}] {repo}"))
            return
        t = time.monotonic()
        if not done and t-self.last < .10:
            return
        self.last = t
        c = self.rows[repo]
        icon = ("!" if c["flags"] else "✓") if done else "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"[int(t*10)%10]
        text = f"{icon} {i}/{total}  {repo[:23]:23} {c['n']:>6} files  {size(c['bytes']):>10}  • {c['flags']} flagged"
        print("\r  " + ink(text[:width()].ljust(width()), GOLD if c["flags"] else MINT),
              end="\n" if done else "", file=sys.stderr, flush=True)

    def finish(self, summary, fp):
        code = summary["exit"]
        elapsed = time.monotonic()-self.started
        title = verdict(self.args, code)
        if self.args.demo:
            title = "DEMO · " + title
        if TTY:
            heading("✓" if not code else "!", title)
            say(f"{summary['assets']} files   ·   {size(summary['bytes'])} read   ·   {elapsed:.1f} s")
            say(f"SHA-256 comparisons   {summary['sha256_compared']} / {summary['assets']}")
            say(f"{summary['differences']} differences   ·   {summary['errors']} errors")
            count = len(self.rows)
            clear = count - sum(bool(c["flags"]) for c in self.rows.values())
            if count and summary["assets"]:
                blocks = int(24*clear/count)
                say(ink("━"*blocks) + ink("━"*(24-blocks), GOLD) + f"  {clear}/{count} repositories without alerts")
            for r, p, why in self.events[:5]:
                say(ink(why + "  ", GOLD) + ink(r + "/" + p, "0"))
        if fp:
            render(fp, self, summary, title)
            say("HTML      " + ink(fp.name if isinstance(fp.name, str) else html_path(self.args.out)))

def html_path(out):
    return str(Path(out).with_suffix(".html")) if not out.endswith(".html") else out + ".html"


def render(fp, dash, summary, title):
    esc = lambda s: html.escape(clean(s))
    args = dash.args
    def table(headers, rows):
        return ("<table><thead><tr>" + "".join(f"<th>{esc(h)}</th>" for h in headers)
                + "</tr></thead><tbody>" + "".join("<tr>" + "".join(f"<td>{esc(v)}</td>" for v in row)
                + "</tr>" for row in rows) + "</tbody></table>")
    inventory = table(["Repository", "Files", "Data read", "Alerts"],
                      [(name, c["n"], size(c["bytes"]), c["flags"]) for name, c in dash.rows.items()])
    alerts = ""
    if dash.events:
        alerts = "<h2>Flagged artifacts</h2>" + table(["Repository", "Path", "Finding"], dash.events)
        alerts += "<p>Showing up to 100 alerts. The JSONL file contains every finding.</p>"
    cards = "".join(f"<div><small>{key}</small><strong>{value}</strong></div>" for key, value in
                    [("Files", summary["assets"]), ("Data read", size(summary["bytes"])),
                     ("Differences", summary["differences"]), ("Errors", summary["errors"])])
    note = "Inventory based on API metadata. No file contents were read." if args.metadata_only else (
        "Downloaded files were compared against the checksums available from Nexus.")
    note += (" SHA-256 values were checked against the supplied baseline." if args.baseline else
             " No independent baseline was supplied.")
    if args.demo:
        note = "Offline simulation. Repository names, file sizes and checksums are fictional."
    if not args.demo:
        note += f" Files read in full: {summary['downloaded']} of {summary['assets']}."
        note += f" SHA-256 comparisons: {summary['sha256_compared']} of {summary['assets']}."
    color = "#ffc677" if summary["exit"] else "#6ce9ce"
    fp.write("""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'">
<title>Nexus Audit • Integrity report</title><style>
*{box-sizing:border-box}body{background:#edf2f6;color:#142c40;font:15px Inter,Arial,sans-serif;margin:0}
main{width:min(980px,94%);margin:32px auto}header{background:#102839;color:white;
padding:28px 32px;border-radius:20px;position:relative;overflow:hidden}
header:after{content:'';position:absolute;right:-75px;top:-150px;width:340px;height:340px;
border-radius:100%;border:1px solid #61d9ca55;box-shadow:0 0 0 24px #61d9ca10,0 0 0 48px #61d9ca10,0 0 0 72px #61d9ca10}
b,small,th{font:600 12px monospace;text-transform:uppercase;letter-spacing:1px}
b{color:#7eeed4}h1{font-size:clamp(23px,4vw,36px);margin:25px 0 8px}article{display:grid;
grid-template-columns:repeat(4,1fr);gap:12px;margin:16px 0}article div,section{background:white;
border:1px solid #dfe7ef;border-radius:15px;padding:20px}strong{display:block;font-size:26px;
margin-top:5px}small,th,p{color:#526a80}section{padding:24px}h2{font-size:18px;margin:24px 0 12px}
h2:first-child{margin-top:0}table{width:100%;border-collapse:collapse;text-align:left}
th,td{padding:11px 8px;overflow-wrap:anywhere;border-bottom:1px solid #e7edf3}
th{background:#f4f8fc}td{font:14px monospace}p{line-height:1.55;font-size:13px}
@media(max-width:680px){article{grid-template-columns:1fr 1fr}section{padding:10px}td,th{font-size:11px;padding:5px}}
@media print{body{background:white}main{margin:0;width:100%}header{print-color-adjust:exact}tr{break-inside:avoid}}
</style><main><header><b>◈ &nbsp; Nexus &nbsp; / &nbsp; Audit &nbsp; · &nbsp; Artifact integrity</b>""")
    fp.write(f"""<h1 style="color:{color}">{esc(title)}</h1>{esc(label(args))} &nbsp; · &nbsp;
{esc(urlsplit(args.url).hostname)} &nbsp; · &nbsp; {esc(summary['time'][:16].replace('T',' '))} UTC
</header><article>{cards}</article><section>{alerts}<h2>Repository coverage</h2>{inventory}
<p>{esc(note)} Only artifacts visible to the current account are in scope.
Matching checksums alone do not establish provenance.</p></section>
<p>Nexus Audit {__version__} &nbsp; / &nbsp; Alexandre AMBIEHL &nbsp; · &nbsp; Nestate</p></main></html>""")


def private(path):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    return os.fdopen(fd, "w", encoding="utf-8")


def audit(args, client, out, scope, reference, fp):
    dash = Dashboard(args)
    if TTY:
        heading("▶", label(args))

    stats = Counter(assets=0, bytes=0, errors=0, differences=0, downloaded=0, sha256_compared=0)
    seen = set()

    def emit(**row):
        dash.record(row)
        print(json.dumps(row, ensure_ascii=True), file=out)

    def error(repo, reason):
        stats["errors"] += 1
        emit(type="error", repo=repo, reason=reason)
        print(clean(f"{repo}: {reason}"), file=sys.stderr)

    emit(type="start", version=__version__, time=now(), scope=scope, metadata_only=args.metadata_only,
         demo=args.demo, compared=bool(args.baseline))
    repos = getattr(args, "selected", args.repo)
    if not repos:
        try:
            repos = sorted({r["name"] for r in client.api("repositories")
                            if r["type"] != "group"})
        except ERRORS as exc:
            error("*", problem(exc))
    for i, repo in enumerate(repos, 1):
        dash.progress(repo, i, len(repos))
        try:
            for asset in client.assets(repo):
                key = repo, asset["path"]
                if not key[1] or asset["repository"] != repo or key in seen:
                    raise RuntimeError("Unexpected repository, empty path or duplicate asset")
                seen.add(key)
                row = inspect(client, asset, repo, args.metadata_only, reference,
                              bool(args.baseline))
                emit(**row)
                stats["assets"] += 1
                stats["downloaded"] += bool(row["computed"])
                compared = (row["nexus"] if args.metadata_only else row["computed"]).get("sha256")
                expected = row.get("reference_sha256") or (
                    row["nexus"].get("sha256") if not args.metadata_only else None)
                if (expected and compared and re.fullmatch("[0-9a-f]{64}", expected)
                        and re.fullmatch("[0-9a-f]{64}", compared)):
                    stats["sha256_compared"] += 1
                stats["bytes"] += row["size"] if row["computed"] else 0
                stats["errors"] += bool(row["issues"])
                stats["differences"] += bool(row["changes"])
                dash.progress(repo, i, len(repos))
                if not TTY and stats["assets"] % 500 == 0:
                    out.flush()
                    print(f"{stats['assets']} files", file=sys.stderr)
            if not dash.rows[repo]["n"]:
                error(repo, "No visible files. The repository may be empty or access may be restricted.")
        except ERRORS as exc:
            error(repo, problem(exc))
        dash.progress(repo, i, len(repos), done=True)
    if not repos and not stats["errors"]:
        error("*", "No visible repositories. Check account permissions.")
    for (repo, path), sha in reference.items():
        status = "UNSEEN" if stats["errors"] else "MISSING"
        emit(type="absent", repo=repo, path=path, reference_sha256=sha, changes=[status])
        stats["differences"] += 1
    code = 2 if stats["errors"] else int(bool(stats["differences"]))
    summary = dict(type="summary", time=now(), exit=code, **stats)
    emit(**summary)
    dash.finish(summary, fp)
    if not TTY:
        print(json.dumps(summary), file=sys.stderr)
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=f"Nexus Audit {__version__}")
    parser.add_argument("--url", default=os.getenv("NEXUS_URL", ""), help="Nexus HTTPS base URL")
    parser.add_argument("--user", default=os.getenv("NEXUS_USER"), help="Nexus username (or use --anonymous)")
    parser.add_argument("--repo", action="append", help="Repository name. Repeat to select several. Defaults to all except groups")
    parser.add_argument("--baseline", help="Approved JSONL baseline indexed by repository and path")
    parser.add_argument("--metadata-only", action="store_true", help="Read API metadata without downloading artifacts")
    parser.add_argument("--timeout", type=int, default=60, help="Network timeout in seconds (default 60)")
    parser.add_argument("--out", default="nexus-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ.jsonl"),
                        help="New JSONL output path. Existing reports are never overwritten")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--demo", action="store_true", help="Offline simulation with two deliberate differences (exit 1)")
    mode.add_argument("--batch", action="store_true", help="Disable interactive prompts for CI")
    parser.add_argument("--anonymous", action="store_true", help="Explicitly allow access without credentials")
    parser.add_argument("--no-html", action="store_true", help="Write the JSONL report only")
    args = parser.parse_args()
    client = None
    if args.demo:
        banner()
        client = demo(args)
    elif len(sys.argv) == 1 and sys.stdin.isatty():
        client = wizard(args)
    base = args.url.rstrip("/")
    if not validate(base) or args.timeout < 1:
        parser.error("Use an HTTPS URL without credentials or query parameters and a positive timeout")
    args.repo = sorted(set(args.repo or []))
    scope = dict(url=base, repositories=args.repo)
    reference = baseline(args.baseline, scope)
    if client is None:
        password = os.getenv("NEXUS_PASSWORD")
        if args.anonymous:
            if args.user or password:
                parser.error("Anonymous mode cannot be combined with configured credentials")
            say(ink("Anonymous access   ·   Publicly visible artifacts only", GOLD))
        elif not args.user:
            parser.error("Set NEXUS_USER or explicitly choose --anonymous")
        if args.user and not password:
            if args.batch or not sys.stdin.isatty():
                parser.error("Set NEXUS_PASSWORD for unattended runs")
            password = getpass.getpass("Nexus password: ")
        client = Nexus(base, args.user, password, args.timeout)
    with ExitStack() as stack:
        if not args.no_html and os.path.lexists(html_path(args.out)):
            raise FileExistsError()
        out = stack.enter_context(private(args.out))
        fp = None if args.no_html else stack.enter_context(private(html_path(args.out)))
        say("JSONL     " + ink(args.out))
        return audit(args, client, out, scope, reference, fp)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        print("Interrupted. A report without a final summary is incomplete.", file=sys.stderr)
        sys.exit(2)
    except FileExistsError:
        print("Output file already exists. Choose a different name.", file=sys.stderr)
        sys.exit(2)
    except ERRORS as exc:
        print("Audit stopped.", problem(exc), file=sys.stderr)
        sys.exit(2)
