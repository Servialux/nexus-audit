"""Offline CLI tests with a simulated HTTP transport."""

import hashlib
import io
import json
import os
import runpy
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

SCRIPT = Path(__file__).resolve().parents[1] / "nexus_audit.py"
BASE = "https://nexus.invalid/context"
API = "/context/service/rest/v1/"
CATALOG = [{"name": "raw", "type": "hosted"}, {"name": "group", "type": "group"}]
ALGORITHMS = ("sha1", "sha256", "sha384", "sha512")


def asset(name="a", content=b"abc", repo="raw"):
    return {
        "repository": repo,
        "path": name,
        "fileSize": len(content),
        "downloadUrl": f"{BASE}/repository/{repo}/{name}",
        "checksum": {a: hashlib.new(a, content).hexdigest() for a in ALGORITHMS},
    }


def page(*items, token=None):
    return {"items": list(items), "continuationToken": token}


class Response(io.BytesIO):
    def __init__(self, value):
        body = value if isinstance(value, bytes) else json.dumps(value).encode()
        super().__init__(body)
        self.status = 200
        self.headers = {"Content-Length": str(len(body))}


class NexusAuditTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.catalog = CATALOG
        self.pages = {("raw", None): page(asset())}
        self.files = {asset()["downloadUrl"]: b"abc"}
        self.requests = []
        self.downloads = []
        self.env = {"NEXUS_URL": BASE}

    def open_request(self, request, timeout):
        """Reject unexpected requests and repeated pages."""
        self.assertEqual(request.get_method(), "GET")
        self.assertGreater(timeout, 0)
        url = request.full_url
        self.requests.append(url)
        parsed = urlsplit(url)
        self.assertTrue(url.startswith(BASE + "/"), url)
        if parsed.path == API + "repositories":
            return Response(self.catalog)
        if parsed.path == API + "assets":
            params = parse_qs(parsed.query)
            key = params["repository"][0], params.get("continuationToken", [None])[0]
            self.assertIn(key, self.pages)
            return Response(self.pages.pop(key))
        self.assertIn(url, self.files)
        self.downloads.append(url)
        value = self.files[url]
        if isinstance(value, int):
            raise HTTPError(url, value, "Simulated error", {}, None)
        return Response(value)

    def cli(self, *args, expected=0, name="run", anonymous=True):
        self.report = self.root / (name + ".jsonl")
        self.html = self.report.with_suffix(".html")
        existing_report = self.report.exists()
        argv = [str(SCRIPT), "--out", str(self.report), *map(str, args)]
        if "--demo" not in argv:
            argv.append("--batch")
            if anonymous:
                argv.append("--anonymous")
        stderr = io.StringIO()
        with patch.dict(os.environ, self.env, clear=True), patch.object(sys, "argv", argv), \
                patch("urllib.request.build_opener") as opener, redirect_stderr(stderr):
            opener.return_value.open.side_effect = self.open_request
            with self.assertRaises(SystemExit) as stopped:
                runpy.run_path(str(SCRIPT), run_name="__main__")
        self.assertEqual(stopped.exception.code, expected, stderr.getvalue())
        if not existing_report and self.report.exists():
            lines = self.report.read_text(encoding="utf-8").splitlines()
            self.rows = [json.loads(line) for line in lines]
            self.summary = self.rows[-1]
            self.assertEqual(self.summary["type"], "summary")
            self.assertEqual(self.summary["exit"], expected)
        return self.report

    def test_version_needs_no_connection_or_report(self):
        output = io.StringIO()
        with redirect_stdout(output):
            self.cli("--version", anonymous=False)
        self.assertEqual(output.getvalue().strip(), "Nexus Audit 1.0")
        self.assertFalse(self.requests)
        self.assertFalse(self.report.exists())
        self.assertFalse(self.html.exists())

    def test_existing_reports_are_not_overwritten(self):
        for suffix in ("jsonl", "html"):
            with self.subTest(suffix=suffix):
                name = "existing-" + suffix
                protected = self.root / (name + "." + suffix)
                protected.write_bytes(b"keep this report")
                self.cli(name=name, expected=2)
                self.assertEqual(protected.read_bytes(), b"keep this report")
                other = self.html if suffix == "jsonl" else self.report
                self.assertFalse(other.exists())
                self.assertFalse(self.requests)

    def test_demo_html_identifies_the_author_and_simulated_findings(self):
        self.cli("--demo", expected=1)
        report = self.html.read_text(encoding="utf-8")
        self.assertIn('<html lang="en"', report)
        self.assertRegex(report, r"<h1[^>]*>[^<]*DEMO[^<]*Findings to review</h1>")
        self.assertIn("Alexandre AMBIEHL", report)
        self.assertIn("Nestate", report)

    def test_report_escapes_asset_names_without_changing_json(self):
        item = asset()
        item["path"] = "release/<em>draft</em>&preview"
        self.pages["raw", None] = page(item)
        self.files[item["downloadUrl"]] = b"def"
        self.cli(expected=1)
        report = self.html.read_text(encoding="utf-8")
        self.assertNotIn(item["path"], report)
        self.assertIn("release/&lt;em&gt;draft&lt;/em&gt;&amp;preview", report)
        self.assertEqual(self.rows[1]["path"], item["path"])

    def test_pagination_all_hashes_and_multiple_blocks(self):
        large = b"x" * (1024 * 1024 + 17)
        second = asset("b", large)
        token = "test+page/2=="
        self.pages["raw", None] = page(asset(), token=token)
        self.pages["raw", token] = page(second)
        self.files[second["downloadUrl"]] = large
        self.cli()
        self.assertEqual(self.summary["assets"], 2)
        self.assertEqual(self.summary["sha256_compared"], 2)
        self.assertEqual(self.summary["bytes"], len(large) + 3)
        self.assertEqual(self.rows[2]["computed"], second["checksum"])
        self.assertFalse(self.pages)

    def test_metadata_inventory_is_not_content_verification(self):
        self.cli("--metadata-only")
        self.assertFalse(self.downloads)
        self.assertEqual(self.summary["downloaded"], 0)
        self.assertEqual(self.summary["sha256_compared"], 0)
        self.assertEqual(self.rows[1]["computed"], {})

    def test_corruption_counts_files_not_algorithms(self):
        self.files[asset()["downloadUrl"]] = b"def"
        self.cli(expected=1)
        self.assertEqual(self.summary["differences"], 1)
        self.assertCountEqual(self.rows[1]["changes"], ["MISMATCH_" + a for a in ALGORITHMS])

    def test_invalid_sha256_cannot_count_as_compared(self):
        item = asset()
        item["checksum"]["sha256"] = "not-a-sha256"
        self.pages["raw", None] = page(item)
        self.cli(expected=2)
        self.assertIn("INVALID_sha256", self.rows[1]["issues"])
        self.assertEqual(self.summary["sha256_compared"], 0)

    def test_missing_sha256_without_reference_is_incomplete(self):
        item = asset()
        del item["checksum"]["sha256"]
        self.pages["raw", None] = page(item)
        self.cli(expected=2)
        self.assertIn("NO_NEXUS_SHA256", self.rows[1]["issues"])

    def test_truncated_download_is_not_counted(self):
        self.files[asset()["downloadUrl"]] = b"ab"
        self.cli(expected=2)
        self.assertEqual(self.summary["downloaded"], 0)
        self.assertEqual(self.summary["errors"], 1)

    def test_external_download_refused_before_request(self):
        item = asset()
        item["downloadUrl"] = "https://other.invalid/file"
        self.pages["raw", None] = page(item)
        self.cli(expected=2)
        self.assertFalse(self.downloads)
        self.assertEqual(self.summary["sha256_compared"], 0)

    def test_failed_download_does_not_skip_next_asset(self):
        self.pages["raw", None] = page(asset(), asset("b"))
        self.files[asset()["downloadUrl"]] = 403
        self.files[asset("b")["downloadUrl"]] = b"abc"
        self.cli(expected=2)
        self.assertIn("HTTP 403", self.rows[1]["issues"])
        self.assertEqual(self.summary["downloaded"], 1)
        self.assertEqual(self.summary["assets"], 2)

    def test_repeated_continuation_token_stops_scan(self):
        self.pages["raw", None] = page(asset(), token="same")
        self.pages["raw", "same"] = page(token="same")
        self.cli(expected=2)
        self.assertEqual(self.summary["errors"], 1)

    def test_duplicate_path_is_not_counted_twice(self):
        self.pages["raw", None] = page(asset(), asset())
        self.cli(expected=2)
        self.assertEqual(self.summary["assets"], 1)

    def test_empty_repository_still_generates_both_reports(self):
        self.pages["raw", None] = page()
        self.cli(expected=2)
        self.assertEqual(self.summary["assets"], 0)
        self.assertEqual(self.summary["bytes"], 0)
        self.assertIn("<html", self.html.read_text(encoding="utf-8"))

    def test_one_visible_repository_does_not_hide_an_empty_one(self):
        self.catalog = CATALOG + [{"name": "empty", "type": "proxy"}]
        self.pages["empty", None] = page()
        self.cli(expected=2)
        self.assertEqual(self.summary["assets"], 1)
        self.assertEqual(self.summary["errors"], 1)

    def test_new_missing_and_modified_against_reference(self):
        self.pages["raw", None] = page(asset(), asset("old"))
        reference = self.cli("--metadata-only", name="reference")
        self.pages["raw", None] = page(asset(content=b"xyz"), asset("new"))
        self.files[asset()["downloadUrl"]] = b"xyz"
        self.files[asset("new")["downloadUrl"]] = b"abc"
        self.cli("--baseline", reference, expected=1)
        changes = {row["path"]: row["changes"] for row in self.rows[1:-1]}
        self.assertEqual(changes, {"a": ["CHANGED"], "new": ["NEW"], "old": ["MISSING"]})
        self.assertEqual(self.summary["differences"], 3)

    def test_incomplete_listing_cannot_establish_deletion(self):
        reference = self.cli(name="reference")
        self.pages["raw", None] = page()
        self.cli("--baseline", reference, expected=2)
        absent = [r for r in self.rows if r["type"] == "absent"]
        self.assertEqual(absent[0]["changes"], ["UNSEEN"])

    def test_metadata_against_same_reference_needs_no_download(self):
        reference = self.cli("--metadata-only", name="reference")
        self.pages["raw", None] = page(asset())
        self.cli("--metadata-only", "--baseline", reference)
        self.assertEqual(self.summary["sha256_compared"], 1)
        self.assertFalse(self.downloads)

    def test_reject_reference_with_missing_summary(self):
        reference = self.cli(name="reference")
        lines = reference.read_text(encoding="utf-8").splitlines()
        reference.write_text("\n".join(lines[:-1]), encoding="utf-8")
        self.requests.clear()
        self.cli("--baseline", reference, expected=2)
        self.assertFalse(self.requests)
        self.assertFalse(self.report.exists())

    def test_demo_runs_offline_and_cannot_be_a_reference(self):
        reference = self.cli("--demo", name="demo", expected=1)
        self.assertTrue(self.rows[0]["demo"])
        self.assertEqual(self.summary["differences"], 2)
        self.assertEqual(self.summary["assets"], 248)
        self.assertFalse(self.requests)
        self.env["NEXUS_URL"] = self.rows[0]["scope"]["url"]
        self.cli("--baseline", reference, expected=2)
        self.assertFalse(self.requests)
        self.assertFalse(self.report.exists())

    def test_batch_anonymous_access_requires_consent(self):
        self.cli(anonymous=False, expected=2)
        self.assertFalse(self.requests)
        self.assertFalse(self.report.exists())

    def test_incomplete_credentials_never_fall_back_to_anonymous(self):
        for key in ("NEXUS_USER", "NEXUS_PASSWORD"):
            with self.subTest(key=key):
                self.env[key] = "fixture"
                self.cli(anonymous=False, expected=2)
                self.assertFalse(self.requests)
                self.assertFalse(self.report.exists())
                del self.env[key]


if __name__ == "__main__":
    unittest.main()
