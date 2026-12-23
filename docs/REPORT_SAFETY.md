# Report safety and usage

## Installation (report viewer)

Use a current, supported browser on an isolated analysis workstation. No additional software is required to view an existing HTML report.

## Usage

1. Use only authorized, synthetic or appropriately protected case data.
2. Preserve the original evidence separately from working copies.
3. Open the generated report.html in a browser with network access disabled.
4. Review findings against original evidence. A heuristic finding is not proof of compromise.
5. Review and redact personal or confidential information before sharing reports.

## Validation

Compare evidence hashes against an independently trusted manifest. A hash alone does not establish provenance or chain of custody. Missing evidence must not be interpreted as absence of compromise.

## Limitations

The HTML escaping change reduces the risk of interpreting evidence strings as markup. It is not a complete security audit. Windows compatibility, evidence integrity, and detection accuracy require independent testing.
