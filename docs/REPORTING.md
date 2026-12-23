# Reporting, integrity and troubleshooting

## Case handling

The importer copies the input archive into data/evidence/<case-id>/collection.zip, records the digest and import time in manifest.json, and writes a single derivative report in HTML and PDF to data/reports/<case-id>/index.html and report.pdf. The portal mounts only reports, read-only. The original source file is not modified. Keep the source in a separate protected evidence store; the workspace is not an immutable evidence vault.

The manifest records only the import and archive digest. Record acquisition details, transfers, custody signatures and authorization separately. Maintain independent trusted digests and backups. Verify with the CLI and investigate mismatches.

## Reviewing the report

The overview counts parsed rows and sources. These are not findings, threats or unique events. Review the report's technical annex for bounded evidence excerpts. When both JSON and CSV exist for the same result, JSON is preferred to avoid duplicate counts. No uploaded binaries are extracted or executed. Investigate in the original Velociraptor case, and use the report as a supporting presentation document. Download the PDF from the case page. Review every shared report for confidential information.

## Limits

Up to 10,000 ZIP members, 100 result tables, 8 MiB per parsed result, 64 MiB total parsed data, 100,000 rows per result, and parsing previews of 50 rows, 20 fields, and 500 characters per cell. The HTML/PDF annex presents up to 10 rows, 8 fields and 300 characters per value per source. Coverage warnings indicate omitted or unreadable results. The presence of a warning does not imply malicious activity. The importer does not support encrypted ZIP results or nested archives. Non-result files are ignored. Full chronology, forensic findings, and technical conclusions remain in Velociraptor; no automated compromise verdict is generated.

## Analyst assessment and notification support

Use the portal's local assessment form (it downloads JSON without transmitting it) or the CLI assessment-template command. Save the JSON in inbox and regenerate with the report command. The private case directory retains assessment.json and report_revision.json, including revision, issue date, approval state and output digests. Both report formats contain the same sections: identification, executive summary, methodology, custody, timeline, findings, IoCs, ATT&CK, root cause, impact, response, recommendation and annex.

Unfilled fields are marked as undetermined. Selecting approved requires key fields; approval is an analyst declaration and not a digital signature or regulatory certification. Review applicable CNCS reporting requirements and submit using the appropriate channel (see https://www.cncs.gov.pt/pt/notificacao-incidentes/). The report is supporting documentation and does not submit a notification.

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

Install requirements.txt, then run python -m unittest discover -s tests -v from the repository root. Tests use synthetic ZIP files only. Real-world Velociraptor format compatibility and the Docker workflow must be validated in the target environment before operational deployment.
