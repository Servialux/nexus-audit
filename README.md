# Nexus Audit

[![Tests](https://github.com/Servialux/nexus-audit/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Servialux/nexus-audit/actions/workflows/tests.yml)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-2675ad)](https://www.python.org/downloads/)
[![License MIT](https://img.shields.io/badge/license-MIT-19796a)](LICENSE)

Check whether the files served by **Sonatype Nexus Repository 3** match their published checksums. Compare a scan with an approved inventory to identify changed, added and missing artifacts.

[Operator guide](HOWTOUSE.md) · [Test suite](tests/test_nexus.py) · [Release notes](CHANGELOG.md)

## Try it in 30 seconds

You need Python 3.9 or later and a writable directory. The CLI uses the Python standard library. The offline demo works without a Nexus account.

```bash
git clone --branch v1.0 https://github.com/Servialux/nexus-audit.git
cd nexus-audit
python3 nexus_audit.py --demo
```

You can also download [the standalone script](https://raw.githubusercontent.com/Servialux/nexus-audit/v1.0/nexus_audit.py) and run it directly. On Windows, replace `python3` with `py -3`.

The demo simulates two checksum mismatches among 248 files. It intentionally returns exit code **1** so you can test how a pipeline handles findings.

![Terminal output from the offline demo with four repositories and two findings](docs/terminal.png)

## Run your first audit

Start the interactive wizard with `python3 nexus_audit.py`. Use a Nexus 3 HTTPS endpoint and a read-only account with browse and read access. Start with one small repository to check permissions and estimate traffic.

| Question | Mode | Network use |
| --- | --- | --- |
| Which files and checksums does Nexus list? | `--metadata-only` | API metadata only |
| Do the downloaded bytes match Nexus? | Full scan | Every selected file, streamed in 1 MiB blocks |
| Which paths or SHA-256 values have changed? | Add `--baseline approved.jsonl` to either mode | Depends on the selected mode |

A full scan recalculates SHA-256 and checks SHA-1, SHA-384 and SHA-512 when Nexus supplies them. A match with Nexus alone does not establish provenance. Keep approved baselines separately and review what each account can see.

## Read the results

The standalone HTML report highlights affected files and coverage by repository. The JSONL journal records each artifact and a final summary for automation.

![Offline HTML report showing two mismatched SHA-256 checksums and coverage by repository](docs/demo.png)

| Exit | Meaning |
| --- | --- |
| `0` | The requested operation completed without differences. An inventory alone checks no file contents. |
| `1` | Differences found. Review the affected paths. |
| `2` | Incomplete, cancelled or invalid run. Check access, coverage and error details. |

See the [Jenkins example](HOWTOUSE.md#run-in-jenkins) for non-interactive use and [troubleshooting](HOWTOUSE.md#troubleshoot) for missing checksums, TLS failures and redirects.

## Run the tests

```bash
python3 -m unittest discover -s tests -v
```

The tests use a simulated HTTP transport and temporary directories. They cover pagination, checksum changes, incomplete scans, report safety and the offline demo. No credentials or live server are needed.

## Credits

**Alexandre AMBIEHL (Nestate)** · [@Servialux](https://github.com/Servialux)

AI co-author · **GPT6.3 Astra**

Independent project released under the [MIT License](LICENSE).
