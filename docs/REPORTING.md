# Reporting, integrity and troubleshooting

## Case handling

The importer copies the input archive into data/evidence/<case-id>/collection.zip, records the digest and import time in manifest.json, and writes a derivative HTML report to data/reports/<case-id>/index.html. The portal mounts only reports, read-only. The original source file is not modified. Keep the source in a separate protected evidence store; the workspace is not an immutable evidence vault.

The manifest records only the import and archive digest. Record acquisition details, transfers, custody signatures and authorization separately. Maintain independent trusted digests and backups. Verify with the CLI and investigate mismatches.

## Reviewing the report

The overview counts parsed rows and sources. These are not findings, threats or unique events. Expand individual artifact result tables to inspect bounded previews. When both JSON and CSV exist for the same result, JSON is preferred to avoid duplicate counts. No uploaded binaries are extracted or executed. Investigate in the original Velociraptor case, and use the report as a supporting presentation document. Print to PDF using your browser. Review every shared report for confidential information.

## Limits

Up to 10,000 ZIP members, 100 result tables, 8 MiB per parsed result, 64 MiB total parsed data, 100,000 rows per result, and previews of 50 rows, 20 fields, and 500 characters per cell. Coverage warnings indicate omitted or unreadable results. The presence of a warning does not imply malicious activity. The importer does not support encrypted ZIP results or nested archives. Non-result files are ignored. Full chronology, forensic findings, and technical conclusions remain in Velociraptor; no automated compromise verdict is generated.

## Troubleshooting

- Empty report: inspect coverage warnings; use a structured export with files in results/.
- Hash mismatch: stop, preserve both copies and confirm which archive the separately recorded digest refers to.
- Portal blank: run the index command and check docker compose logs portal.
- Port conflict: adjust the loopback host port in compose.yaml.
- Offline deployment: build the image on an approved connected system, then use an approved image transfer workflow; no network is required for importing results.
- Sensitive reports: the portal has no authentication and should remain loopback-only. Do not publish reports or mount raw evidence into the web container.
- Concurrent imports: run imports sequentially to avoid index refresh races.
- Disk space: ensure capacity for a full copy of the exported archive and reports.

## Project validation

Run python -m unittest discover -s tests -v from the repository root. Tests use synthetic ZIP files only. Real-world Velociraptor format compatibility and the Docker workflow must be validated in the target environment before operational deployment.
