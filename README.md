# DFIR Reporting Workspace

A local, offline-first reporting companion for Velociraptor. Velociraptor performs collection and forensic investigation; this repository converts structured export results into a consistent, browsable case report. No custom endpoint agent or PowerShell collector is required.

## Workflow

1. Prepare and run an authorized Velociraptor offline collection.
2. Transfer the resulting collection to a dedicated analysis workstation without reconnecting the endpoint.
3. Investigate in Velociraptor and export an unencrypted analysis copy of the structured results.
4. Import that ZIP into this workspace, optionally using a trusted SHA-256 digest.
5. Review the case in the local portal; print the report to PDF if needed.

## Install on Ubuntu / Docker

Requires Docker Engine and Docker Compose v2. Use a dedicated, access-controlled forensic workstation; do not connect this service to an organization's production network.

```bash
git clone https://github.com/nepttunus/windows-dfir-ecosystem.git
cd windows-dfir-ecosystem
mkdir -p inbox data/reports
chmod 700 inbox data
docker compose build
docker compose run --rm reporter index
docker compose up -d portal
```

Open http://127.0.0.1:8088 on the analysis workstation. The portal binds to loopback only; it has no authentication and must not be exposed directly to other networks. For approved remote administration use an authenticated SSH tunnel, or deploy behind your organization's authenticated gateway.

## Import a case

Place the authorized analysis ZIP in `inbox/export.zip`. Record the original acquisition digest separately; if importing a derived export, use the digest of that export.

```bash
docker compose run --rm reporter import /inbox/export.zip --label "CASE-001"
```

To compare with an independently recorded digest, add `--expected-sha256 YOUR_DIGEST`. The command prints a case ID. Refresh the portal. To verify the stored archive later:

```bash
docker compose run --rm reporter verify CASE_ID
```

Replace CASE_ID with the returned identifier. An absent expected digest is explicitly marked as not independently verified. Hash matching does not establish provenance or a complete chain of custody.

## Documentation

- [Velociraptor collection and export How-To](docs/VELOCIRAPTOR.md)
- [Reporting, integrity and troubleshooting](docs/REPORTING.md)

## Local development and testing

Python 3.10+; no third-party packages are needed.

```bash
python -m unittest discover -s tests -v
python dfir.py --root data index
python dfir.py --root data import inbox/export.zip --label "CASE-001"
python -m http.server 8088 --bind 127.0.0.1 --directory data/reports
```

## Scope

The portal provides case indexing, transfer hash checking, ZIP preservation, result table previews, counts, and coverage warnings. It does not interpret malware, recover deleted evidence, run artifacts, implement automated correlation, guarantee comprehensive coverage, or independently confirm compromise. Perform substantive forensic analysis in Velociraptor and use this workspace for presentation and review. For PDF output use the browser's Print to PDF function, expanding desired artifact sections first.

Only use authorized data. Reports remain sensitive; review and redact before sharing. The old custom collector is no longer part of the active architecture.

MIT license.
