# Local reporting guide

## Install

Use Python 3.10 or later in a dedicated virtual environment. From the repository root:

```sh
python -m venv .venv
```

Activate with `.venv\Scripts\Activate.ps1` on Windows or `source .venv/bin/activate` on Linux. Then:

```sh
python -m pip install -r requirements.txt
python -m pip install -e .
```

## Offline use

Prepare the environment and dependencies on an approved connected workstation before disconnecting. For optional PDF rendering, install Chromium with `python -m playwright install chromium` before going offline. Existing HTML reports need only a browser.

## Sample report

Work on a copy of the bundled synthetic sample case, never the original evidence. From the repository root, with the sample copied to `sample_case/CASE-DEMO-HOST01` in your working copy:

```sh
python -m reporter.report_builder --case-path sample_case/CASE-DEMO-HOST01
```

Open `11_reports/report.html` in the working case. Review findings and timestamps against the source material. Reports are not proof of compromise. Do not share generated packages without reviewing and redacting confidential data.

## Tests

```sh
python -m pytest -q
```

## Integrity

Keep original evidence read-only. Compare SHA-256 digests with a trusted manifest created at acquisition. A matching digest does not establish provenance. Document any discrepancies and do not overwrite originals.

See [report safety](REPORT_SAFETY.md) for limitations.
