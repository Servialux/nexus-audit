# Nexus Audit v1.0 · Operator guide

Start with the offline demo, then inventory one small repository before downloading any artifacts.

## Install

Use Python 3.9 or later and a writable directory for reports. The CLI uses only the Python standard library. Download [nexus_audit.py](nexus_audit.py) from [Servialux/nexus-audit](https://github.com/Servialux/nexus-audit) or clone the repository.

**macOS and Linux**

```sh
git clone --branch v1.0 https://github.com/Servialux/nexus-audit.git
cd nexus-audit
python3 --version
python3 nexus_audit.py --help
```

**Windows PowerShell** · From the directory containing the downloaded script, run the following commands. Use `py -3` in place of `python3` throughout this guide.

```powershell
py -3 --version
py -3 nexus_audit.py --help
```

## Try the offline demo

```sh
python3 nexus_audit.py --demo
```

The demo simulates 248 files in four repositories without contacting Nexus. Two intentional checksum mismatches produce exit code `1`. Open the generated HTML file in a browser.

![Demo terminal showing the final counts and two checksum mismatches](docs/terminal.png)

![HTML summary of the simulated audit](docs/demo.png)

## Run the wizard

Use a Nexus Repository 3 account with **browse** and **read** access to the intended repositories. Have the HTTPS base URL ready, including any context path such as `https://nexus.example.org/nexus`.

1. Run `python3 nexus_audit.py` in a terminal without arguments.
2. Select the live connection and enter the URL and username. The next prompt masks your password or token.
3. Select repositories by number, such as `1,3`. The default `*` includes all visible repositories except groups.
4. Choose the metadata inventory first. It reads checksums from the API. A full audit downloads each file in 1 MiB chunks and recalculates checksums. These reads can refresh proxy caches and affect download history.
5. Leave the baseline blank on the first run. Choose a new JSONL filename and confirm. Existing reports are never overwritten.

Repeat with a full audit on the pilot repository. Review the traffic and coverage before expanding the scope.

## Compare against an approved baseline

The following shell commands prompt for a password when `NEXUS_PASSWORD` is unset.

```sh
export NEXUS_URL='https://nexus.example.org'
export NEXUS_USER='audit'
python3 nexus_audit.py --repo raw-hosted --out initial.jsonl
```

Independently verify the initial inventory and protect the approved copy from modification. Use the same URL and repository selection for subsequent runs. Repeat `--repo` to select multiple repositories. An explicit list and automatic discovery are distinct scopes.

```sh
python3 nexus_audit.py --repo raw-hosted --baseline initial.jsonl --out review.jsonl
```

A baseline must be a complete, nonempty JSONL report with a valid SHA-256 per asset and no errors or differences. Demo reports are rejected. Adding `--metadata-only` compares the API's SHA-256 values with the baseline without reading file contents.

## Run in Jenkins

On a Unix agent with the script checked out, bind a Jenkins **Username with password** credential. Replace the example credential ID, URL and repository.

```groovy
withCredentials([usernamePassword(
    credentialsId: 'nexus-readonly',
    usernameVariable: 'NEXUS_USER',
    passwordVariable: 'NEXUS_PASSWORD'
)]) {
    sh '''
        set +x
        export NEXUS_URL="https://nexus.example.org"
        python3 nexus_audit.py --batch --repo raw-hosted --out "audit-${BUILD_NUMBER}.jsonl"
    '''
}
```

This step runs a full audit and fails on either nonzero exit code. Retain reports even on failure. Restrict access because reports include internal paths. For intentional public access, use `--anonymous` with both credential variables unset.

## Interpret results

| Exit | Meaning |
| --- | --- |
| `0` | Requested operation completed without differences. Inventory alone verifies no file contents. |
| `1` | Review checksum mismatches or changes to the baseline inventory. |
| `2` | Incomplete, cancelled or invalid run. Resolve errors before drawing conclusions. |

HTML shows up to 100 alerts. The JSONL journal contains all findings. Check the final `summary` for `assets`, `downloaded` and `sha256_compared`. Treat a missing summary as an incomplete run.

- `MISMATCH_sha256` flags a difference between the downloaded bytes and Nexus metadata. `CHANGED` flags a difference from the approved baseline.
- `NEW` and `MISSING` identify added or absent paths. `UNSEEN` means incomplete coverage prevents confirming absence.

## Troubleshoot

| Symptom | Action |
| --- | --- |
| HTTP 401 or 403, empty results | Verify credentials, permissions and repository names. An empty selected repository triggers exit `2`. |
| Certificate failure | Set `SSL_CERT_FILE` to a trusted PEM bundle that includes the internal CA. |
| Redirect or external download URL | Check the reverse proxy and direct storage downloads. The CLI refuses redirects and URLs outside the configured Nexus base. |
| `NO_NEXUS_SHA256` | Nexus omitted SHA-256. A full audit can compare the downloaded bytes with an approved SHA-256 baseline. |

Coverage is limited to visible assets. Matching Nexus metadata alone cannot establish provenance or reconstruct earlier downloads. Dependencies fetched directly from another registry are outside this audit.
