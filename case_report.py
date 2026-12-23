"""One report, two formats. Analyst statements are never inferred from evidence counts."""
from datetime import datetime, timezone
from html import escape
import json
from pathlib import Path
import re

BRAND = "Prosegur Cybersecurity"
TITLE = "Relatório de Investigação Forense Digital"
PENDING = "Por determinar / não validado"
FIELDS = [
    ("Identificação e controlo documental", [
        ("client", "Entidade / cliente"), ("incident_id", "Referência do incidente"),
        ("author", "Analista responsável"), ("reviewer", "Revisor / aprovador"),
        ("contact", "Ponto de contacto da entidade"), ("classification", "Classificação da informação"),
        ("notification_reference", "Referência MyCiber / CERT.PT, se aplicável")]),
    ("Resumo executivo", [("executive_summary", "Descrição e resultados principais"), ("incident_status", "Estado do incidente")]),
    ("Âmbito e metodologia", [("scope", "Âmbito e sistemas analisados"), ("methodology", "Método, versões das ferramentas e limitações"), ("acquisition", "Data UTC, operador e método de aquisição")]),
    ("Preservação e cadeia de custódia", [("custody", "Registo de custódia e transferências"), ("original_digest", "Hash do original e referência externa")]),
    ("Cronologia do incidente", [("detected_at", "Deteção (UTC)"), ("started_at", "Início conhecido (UTC)"), ("significant_at", "Início de impacto significativo (UTC)"), ("ended_at", "Fim do impacto (UTC)"), ("timeline", "Cronologia validada: data UTC, evento, fonte")]),
    ("Resultados técnicos", [("findings", "Findings: criticidade, confiança, descrição, evidência"), ("iocs", "Indicadores de comprometimento validados"), ("mitre", "MITRE ATT&CK: técnica, evidência e confiança")]),
    ("Causa raiz e caracterização", [("root_cause", "Causa raiz e grau de confiança"), ("incident_category", "Categoria, vetor e efeitos"), ("attribution", "Atribuição, se sustentada por evidência")]),
    ("Avaliação de impacto", [("affected_assets", "Sistemas, serviços e ativos afetados"), ("affected_users", "Utilizadores afetados (número/estimativa)"), ("duration", "Duração da perturbação"), ("geography", "Distribuição geográfica e impacto transfronteiriço"), ("data_impact", "Dados afetados e impacto na confidencialidade, integridade e disponibilidade"), ("business_impact", "Impacto operacional e no negócio"), ("residual_impact", "Impacto residual"), ("recovery_eta", "Previsão / data de recuperação total")]),
    ("Resposta e recuperação", [("containment", "Contenção"), ("mitigation", "Mitigação e erradicação"), ("recovery", "Recuperação e validação")]),
    ("Recomendações e conclusões", [("recommendations", "Ações recomendadas, prioridade, responsável e prazo"), ("conclusion", "Conclusões e limitações da investigação")]),
]
KEYS = {k for _, fields in FIELDS for k, _ in fields}
REQUIRED = {"client", "incident_id", "author", "reviewer", "contact", "executive_summary", "scope", "methodology", "detected_at", "incident_category", "affected_assets", "business_impact", "mitigation", "conclusion"}

def template():
    return {"status": "draft", **{k: ("Confidencial" if k == "classification" else "") for k in sorted(KEYS)}}

def load_assessment(path):
    if path.stat().st_size > 512 * 1024:
        raise ValueError("Assessment exceeds 512 KiB")
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(value, dict) or set(value) - (KEYS | {"status"}):
        raise ValueError("Unknown assessment field or invalid JSON object")
    result = template()
    for k, v in value.items():
        if not isinstance(v, str) or len(v) > 16000:
            raise ValueError("Assessment fields must be strings of up to 16000 characters")
        result[k] = v.strip()
    if result["status"] not in {"draft", "approved"}:
        raise ValueError("status must be draft or approved")
    if result["status"] == "approved":
        missing = sorted(k for k in REQUIRED if not result[k])
        if missing:
            raise ValueError("Approval blocked; incomplete fields: " + ", ".join(missing))
    return result

def clean(value):
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff]", "�", str(value))

def content(meta, tables, warnings, assessment, *, revision, issued_at):
    """Build the same document content for HTML and PDF."""
    status = "APROVADO PELO ANALISTA (declaração manual)" if assessment["status"] == "approved" else "RASCUNHO — não enviar sem revisão"
    blocks = [
        ("Controlo do relatório", [
            ("Estado", status), ("Caso", meta["label"]), ("ID interno", meta["id"]),
            ("Versão", str(revision)), ("Emissão UTC", issued_at), ("Importação UTC", meta["imported_utc"]),
            ("Classificação", assessment.get("classification") or "Confidencial"),
        ]),
    ]
    for title, fields in FIELDS:
        rows = [(label, assessment.get(k) or PENDING) for k, label in fields]
        if title.startswith("Preservação"):
            rows += [("SHA-256 do ZIP importado", meta["sha256"]), ("Verificação de transferência", {"Matched supplied digest": "Corresponde ao SHA-256 fornecido", "Not independently verified": "Não verificado de forma independente"}.get(meta["transfer_check"], meta["transfer_check"])),
                     ("Limite da verificação", "A comparação de hashes não comprova a proveniência; a cadeia de custódia deve ser registada separadamente.")]
        blocks.append((title, rows))
    count = sum(t["count"] for t in tables)
    blocks.append(("Anexo técnico — inventário e cobertura", [
        ("Importação", f"{len(tables)} tabelas · {count} registos processados"),
        ("Interpretação", "Contagens de registos não são contagens de incidentes. A análise e a validação de findings são feitas no Velociraptor e pelo analista."),
        ("Avisos de cobertura", "\n".join(warnings) if warnings else "Sem avisos do importador; não representa garantia de cobertura integral."),
        ("Limites", "Excertos: até 10 registos por tabela, 8 campos por registo, 300 caracteres por valor. O ZIP completo permanece no arquivo privado."),
    ] + [(t["source"], str(t["count"]) + ("+" if t["limited"] else "") + " registos") for t in tables]))
    for t in tables:
        rows = []
        for i, row in enumerate(t["preview"][:10], 1):
            values = []
            for k, v in list(row.items())[:8]:
                text = str(v)
                values.append(str(k)[:120] + ": " + text[:300] + (" …" if len(text) > 300 else ""))
            rows.append(("Registo " + str(i), "\n".join(values)))
        if rows:
            blocks.append(("Excerto — " + t["source"], rows))
    return [(clean(title), [(clean(k), clean(v)) for k, v in rows]) for title, rows in blocks]

CSS = """body{font:15px system-ui,sans-serif;background:#f4f4f4;color:#202124;margin:0}main{max-width:980px;margin:auto;padding:28px}.cover{background:#202124;color:white;border-top:14px solid #ffcf00;padding:36px 32px;margin:12px 0 28px}.brand{color:#ffcf00;font-size:20px;font-weight:800}.cover h1{font-size:36px;line-height:1.15;margin:32px 0 15px}.cover p{font-size:17px}section{background:white;border:1px solid #ddd;padding:24px;margin:16px 0}h2{font-size:21px;border-left:5px solid #ffcf00;padding-left:12px;margin:0 0 16px}dl{margin:0}dt{font-weight:700;color:#333;padding-top:10px}dd{margin:5px 0 12px;white-space:pre-wrap;overflow-wrap:anywhere}a{color:#333}.status{border:1px solid #bbb;padding:8px;display:inline-block}footer{font-size:12px;color:#444;margin:24px 0}@media print{body{background:white}main{padding:0}section{border:0;break-inside:auto;margin:8px 0}h2,dt{break-after:avoid}.cover{break-after:page}.nav{display:none}}"""

def render_html(meta, blocks, assessment):
    e = lambda v: escape(clean(v), quote=True)
    intro = '<nav class="nav"><a href="../index.html">Casos</a> · <a href="report.pdf">Descarregar PDF</a></nav>'
    control = dict(blocks[0][1])
    intro += '<div class="cover"><div class="brand">' + e(BRAND) + '</div><h1>' + e(TITLE) + '</h1><p>' + e(meta["label"]) + '</p><p>Versão ' + e(control['Versão']) + ' · ' + e(control['Emissão UTC']) + '</p><p>' + e(control['Classificação']) + '</p><p class="status">' + e("APROVADO" if assessment["status"] == "approved" else "RASCUNHO") + '</p></div>'
    body = "".join("<section><h2>" + e(title) + "</h2><dl>" + "".join("<dt>" + e(k) + "</dt><dd>" + e(v) + "</dd>" for k, v in rows) + "</dl></section>" for title, rows in blocks)
    return ('<!doctype html><html lang="pt-PT"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">"
            "<title>" + e(TITLE) + "</title><style>" + CSS + "</style></head><body><main>" + intro + body + "<footer>" + e(BRAND) + " · Documento de investigação · Divulgação controlada</footer></main></body></html>")

def render_pdf(path, meta, blocks, assessment):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, PageBreak
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    regular, bold = "Helvetica", "Helvetica-Bold"
    directory = Path("/usr/share/fonts/truetype/dejavu")
    if (directory / "DejaVuSans.ttf").exists():
        pdfmetrics.registerFont(TTFont("DFIRRegular", str(directory / "DejaVuSans.ttf")))
        pdfmetrics.registerFont(TTFont("DFIRBold", str(directory / "DejaVuSans-Bold.ttf")))
        regular, bold = "DFIRRegular", "DFIRBold"
    dark = colors.HexColor("#202124")
    yellow = colors.HexColor("#ffcf00")
    doc = SimpleDocTemplate(str(path), pagesize=A4, rightMargin=46, leftMargin=46, topMargin=65, bottomMargin=48,
                            title=TITLE, author=BRAND)
    head = ParagraphStyle("heading", fontName=bold, fontSize=15, leading=20, textColor=dark, spaceBefore=15, spaceAfter=8, keepWithNext=True, borderColor=yellow, borderWidth=1, borderPadding=6)
    key = ParagraphStyle("key", fontName=bold, fontSize=10, leading=14, spaceBefore=5, keepWithNext=True)
    val = ParagraphStyle("value", fontName=regular, fontSize=10, leading=15, splitLongWords=True, spaceAfter=9)
    cover = ParagraphStyle("cover", fontName=bold, fontSize=28, leading=35, textColor=dark)
    def p(value, style):
        return Paragraph(escape(clean(value)).replace("\n", "<br/>"), style)
    def header(canvas, d):
        w, h = A4
        canvas.setFillColor(yellow)
        canvas.rect(0, h-13, w, 13, fill=1, stroke=0)
        canvas.setFillColor(dark)
        canvas.setFont(bold, 10)
        canvas.drawString(46, h-37, BRAND)
        canvas.setFont(regular, 8)
        canvas.drawString(46, 26, "Divulgação controlada")
        canvas.drawRightString(w-46, 26, f"Página {d.page}")
    control = dict(blocks[0][1])
    story = [Spacer(1, 100), p(BRAND, head), Spacer(1, 25), p(TITLE, cover),
             Spacer(1, 18), p(meta["label"], val), p("Versão " + control["Versão"] + " · " + control["Emissão UTC"], val), p(control["Classificação"], val), p("APROVADO" if assessment["status"] == "approved" else "RASCUNHO — não enviar sem revisão", key), PageBreak()]
    for title, rows in blocks:
        story.append(p(title, head))
        for k, v in rows:
            story.extend([p(k, key), p(v, val)])
    doc.build(story, onFirstPage=header, onLaterPages=header)

def assessment_editor():
    """Offline form: downloads a JSON file; never transmits data."""
    panels = []
    for title, fields in FIELDS:
        fields_html = "".join(
            '<label for="' + k + '">' + escape(label) + '</label><textarea id="' + k + '" name="' + k + '" maxlength="16000" rows="3">' +
            ("Confidencial" if k == "classification" else "") + "</textarea>" for k, label in fields)
        panels.append("<section><h2>" + escape(title) + "</h2>" + fields_html + "</section>")
    return ('<!doctype html><html lang="pt-PT"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">"
            '<title>Parecer do analista</title><style>' + CSS +
            'label{display:block;font-weight:600;margin:12px 0 4px}textarea,select{box-sizing:border-box;width:100%;font:inherit;padding:8px;border:1px solid #999;border-radius:4px}button{background:#ffcf00;color:#202124;border:0;padding:14px 20px;font-weight:700;cursor:pointer}input{margin:12px 0}</style></head><body><main>'
            '<p><a href="index.html">Casos</a></p><h1>Parecer do analista</h1><p>Preenche os dados validados. O formulário gera um JSON local; não envia nem guarda dados no servidor.</p>'
            '<label for="load">Carregar parecer existente (opcional)</label><input id="load" type="file" accept=".json,application/json"><form id="assessment">'
            + "".join(panels) +
            '<section><label for="status">Estado documental</label><select name="status" id="status"><option value="draft">Rascunho</option><option value="approved">Aprovado manualmente</option></select>'
            '<p>A aprovação deve ser feita depois da revisão das evidências e dos requisitos aplicáveis. A geração rejeita aprovações sem campos essenciais.</p>'
            '<button type="submit">Guardar parecer JSON</button><p id="message" role="status"></p></section></form><script src="assessment.js"></script></main></body></html>')

EDITOR_JS = """
const form = document.getElementById('assessment');
const message = document.getElementById('message');
document.getElementById('load').addEventListener('change', async (event) => {
  try {
    const file = event.target.files[0];
    if (!file || file.size > 524288) throw new Error('Ficheiro inválido ou demasiado grande');
    const data = JSON.parse(await file.text());
    if (!data || Array.isArray(data) || typeof data !== 'object') throw new Error('JSON inválido');
    for (const element of form.elements) {
      if (element.name && typeof data[element.name] === 'string') element.value = data[element.name];
    }
    message.textContent = 'Parecer carregado.';
  } catch (error) { message.textContent = error.message; }
});
form.addEventListener('submit', event => {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(form));
  const blob = new Blob([JSON.stringify(data, null, 2)], {type: 'application/json'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = 'assessment.json';
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  message.textContent = 'Coloca o JSON na pasta inbox e gera novamente o relatório do caso.';
});
"""
