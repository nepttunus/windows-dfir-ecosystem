"""Local, offline reporting for authorized Velociraptor exports."""
import argparse
import csv
import hashlib
import html
import io
import json
import os
import shutil
import stat
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote
import case_report

MAX_MEMBER = 8 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_MEMBERS = 10000
MAX_TABLES = 100
PREVIEW = 50
MAX_ROWS = 100000

def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def esc(value):
    return html.escape(str(value), quote=True)

def cell(value):
    text = json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value)
    return text if len(text) <= 500 else text[:500] + " … [truncated]"

def rows_from(name, content):
    text = content.decode("utf-8-sig")
    if name.lower().endswith(".csv"):
        yield from csv.DictReader(io.StringIO(text))
        return
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        for line in text.splitlines():
            if line.strip():
                yield json.loads(line)
        return
    if isinstance(data, list):
        yield from data
    elif isinstance(data, dict):
        yield data
    else:
        raise ValueError("Expected objects")

def summarize(archive):
    tables, warnings = [], []
    budget = MAX_TOTAL
    with zipfile.ZipFile(archive) as z:
        infos = z.infolist()
        if len(infos) > MAX_MEMBERS:
            raise ValueError("Archive exceeds member limit")
        results = []
        seen = set()
        for item in infos:
            name = item.filename.lstrip("/")
            if item.is_dir() or not name.startswith("results/"):
                continue
            if not name.lower().endswith((".json", ".jsonl", ".csv")):
                continue
            if name in seen:
                raise ValueError("Duplicate result member")
            seen.add(name)
            results.append((name, item))
        # Prefer JSON when CSV represents the same result.
        json_stems = {n.rsplit(".", 1)[0] for n, _ in results if n.lower().endswith((".json", ".jsonl"))}
        for name, item in sorted(results, key=lambda x: x[0]):
            if name.lower().endswith(".csv") and name.rsplit(".", 1)[0] in json_stems:
                continue
            if len(tables) >= MAX_TABLES:
                warnings.append("Additional result tables omitted: table limit reached.")
                break
            if stat.S_ISLNK(item.external_attr >> 16) or item.flag_bits & 1:
                warnings.append(name + ": link or encrypted member skipped")
                continue
            if item.file_size > MAX_MEMBER or item.file_size > budget:
                warnings.append(name + ": result size or total budget exceeded")
                continue
            try:
                with z.open(item) as f:
                    content = f.read(MAX_MEMBER + 1)
                if len(content) > MAX_MEMBER or len(content) > budget:
                    raise ValueError("Read limit exceeded")
                budget -= len(content)
                count, preview, columns, truncated = 0, [], [], False
                for row in rows_from(name, content):
                    if not isinstance(row, dict):
                        raise ValueError("Non-object result row")
                    if count >= MAX_ROWS:
                        truncated = True
                        break
                    count += 1
                    if len(preview) < PREVIEW:
                        for k in row:
                            if k not in columns and len(columns) < 20:
                                columns.append(k)
                        preview.append({k: cell(row.get(k, "")) for k in columns})
                tables.append({"source": unquote(name), "count": count, "limited": truncated,
                               "columns": columns, "preview": preview})
            except (ValueError, UnicodeError, RuntimeError, OSError, csv.Error, zipfile.BadZipFile) as exc:
                warnings.append(name + ": " + type(exc).__name__)
    if not tables:
        warnings.append("No readable structured result tables. Use an unencrypted analysis export.")
    return tables, warnings

STYLE = """body{font:15px system-ui,sans-serif;background:#f4f6fa;color:#17233c;margin:0}main{max-width:1180px;margin:auto;padding:32px}h1{font-size:30px}h2{font-size:20px}a{color:#175cd3}section{background:white;border:1px solid #dfe5ef;border-radius:12px;padding:20px;margin:18px 0}.scroll{overflow:auto}table{border-collapse:collapse;width:100%}td,th{padding:10px;border-bottom:1px solid #e6eaf0;text-align:left;vertical-align:top;overflow-wrap:anywhere;min-width:100px}th{background:#edf2f8}.muted{color:#526078}.warning{color:#8f4600;overflow-wrap:anywhere}code{overflow-wrap:anywhere}summary{cursor:pointer;font-weight:600}"""
def page(title, body):
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">"
            '<title>' + esc(title) + '</title><style>' + STYLE + '</style></head><body><main>'
            + body + '</main></body></html>')

def atomic_text(path, text):
    temp = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    temp.write_text(text, encoding="utf-8")
    os.replace(temp, path)

def index(root):
    public = root / "reports"
    public.mkdir(parents=True, exist_ok=True)
    atomic_text(public / "assessment.html", case_report.assessment_editor())
    atomic_text(public / "assessment.js", case_report.EDITOR_JS)
    links = []
    for path in sorted((root / "evidence").glob("*/manifest.json")):
        try:
            meta = json.loads(path.read_text(encoding="utf-8"))
            ident = path.parent.name
            if (public / ident / "index.html").is_file():
                links.append('<tr><td><a href="'+esc(ident)+'/index.html">'+esc(meta["label"])+'</a></td><td>'+esc(meta["imported_utc"])+'</td><td>'+esc(meta["transfer_check"])+'</td></tr>')
        except (ValueError, OSError, KeyError):
            continue
    atomic_text(public / "index.html", page("DFIR reports", '<h1>DFIR — Casos</h1><p><a href="assessment.html">Preencher parecer do analista</a></p><p class="muted">Área local · resultados Velociraptor</p><section><table><thead><tr><th>Case</th><th>Imported UTC</th><th>Transfer check</th></tr></thead><tbody>'+''.join(links)+'</tbody></table></section>'))

def validate_id(ident):
    if len(ident) != 32 or any(c not in "0123456789abcdef" for c in ident):
        raise ValueError("Invalid case ID")

def generate_report(root, ident, assessment_path=None):
    validate_id(ident)
    private = root / "evidence" / ident
    public = root / "reports" / ident
    meta = json.loads((private / "manifest.json").read_text(encoding="utf-8"))
    archive = private / "collection.zip"
    if digest(archive) != meta["sha256"]:
        raise ValueError("Stored archive hash mismatch; report not generated")
    stored = private / "assessment.json"
    assessment = case_report.load_assessment(assessment_path or stored) if (assessment_path or stored.exists()) else case_report.template()
    revision_path = private / "report_revision.json"
    revision = json.loads(revision_path.read_text(encoding="utf-8"))["revision"] + 1 if revision_path.exists() else 1
    issued = datetime.now(timezone.utc).isoformat()
    tables, warnings = summarize(archive)
    if digest(archive) != meta["sha256"]:
        raise ValueError("Archive changed during analysis")
    blocks = case_report.content(meta, tables, warnings, assessment, revision=revision, issued_at=issued)
    public.mkdir(parents=True, exist_ok=True)
    temporary_pdf = public / (uuid.uuid4().hex + ".tmp")
    try:
        case_report.render_pdf(temporary_pdf, meta, blocks, assessment)
        rendered = case_report.render_html(meta, blocks, assessment)
        os.replace(temporary_pdf, public / "report.pdf")
        atomic_text(public / "index.html", rendered)
        atomic_text(stored, json.dumps(assessment, indent=2, ensure_ascii=False))
        atomic_text(revision_path, json.dumps({"revision": revision, "issued_utc": issued, "status": assessment["status"], "pdf_sha256": digest(public / "report.pdf"), "html_sha256": digest(public / "index.html")}, indent=2))
    finally:
        temporary_pdf.unlink(missing_ok=True)
    return public / "report.pdf"

def import_case(root, source, label, expected=None):
    if not source.is_file():
        raise ValueError("Source must be a regular ZIP file")
    ident = uuid.uuid4().hex
    private = root / "evidence" / ident
    public = root / "reports" / ident
    private.mkdir(parents=True, mode=0o700)
    try:
        copied = private / "collection.zip"
        shutil.copyfile(source, copied)
        sha = digest(copied)
        if expected and sha.lower() != expected.strip().lower():
            raise ValueError("SHA-256 mismatch; import rejected")
        meta = {"id": ident, "label": label, "sha256": sha,
                "imported_utc": datetime.now(timezone.utc).isoformat(),
                "transfer_check": "Matched supplied digest" if expected else "Not independently verified"}
        atomic_text(private / "manifest.json", json.dumps(meta, indent=2))
        generate_report(root, ident)
        index(root)
        return ident
    except Exception:
        shutil.rmtree(private, ignore_errors=True)
        shutil.rmtree(public, ignore_errors=True)
        raise

def verify(root, ident):
    validate_id(ident)
    p = root / "evidence" / ident
    manifest = json.loads((p / "manifest.json").read_text(encoding="utf-8"))
    return digest(p / "collection.zip") == manifest["sha256"]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("data"))
    subs = parser.add_subparsers(dest="action", required=True)
    imp = subs.add_parser("import")
    imp.add_argument("archive", type=Path)
    imp.add_argument("--label", required=True)
    imp.add_argument("--expected-sha256")
    ver = subs.add_parser("verify")
    ver.add_argument("case_id")
    subs.add_parser("index")
    subs.add_parser("assessment-template")
    rep = subs.add_parser("report")
    rep.add_argument("case_id")
    rep.add_argument("--assessment", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "import":
            print(import_case(args.root, args.archive, args.label, args.expected_sha256))
        elif args.action == "verify":
            ok = verify(args.root, args.case_id)
            print("MATCH" if ok else "MISMATCH")
            return 0 if ok else 1
        elif args.action == "assessment-template":
            print(json.dumps(case_report.template(), indent=2, ensure_ascii=True))
        elif args.action == "report":
            print(generate_report(args.root, args.case_id, args.assessment))
        else:
            index(args.root)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        parser.exit(1, f"Error: {exc}\n")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
