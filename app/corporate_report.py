"""
Reporte Corporativo de Madurez — Cortex XDR
Genera un informe ejecutivo profesional con análisis profundo desde la API:
resumen ejecutivo, scorecards por dominio, desgloses detallados (OS, estado,
versiones, MITRE, fuentes de alerta, incidentes críticos abiertos) y roadmap
de remediación priorizado.  Salida: out/corporate_report.html
"""
import os, html
from collections import Counter
from datetime import datetime, timezone
from cortex_assessment import (
    clear_alert_checkpoint,
    load_or_collect_raw_data,
    pct,
    days_since,
    latest_versions,
    requested_collection_cap,
    vtuple,
    OS_MAP,
)

ROOT = os.path.dirname(os.path.abspath(__file__))

def esc(v):
    return html.escape(str(v)) if v is not None else ""

def now_days(ms):
    return None if not ms else (datetime.now(timezone.utc).timestamp() - ms / 1000) / 86400

def top_counter(items, n=10):
    c = Counter(x for x in items if x)
    return c.most_common(n)

def analyze(d):
    eps = d["endpoints"]; total = len(eps) or 1
    latest = latest_versions(d["versions"])
    by_os = Counter(OS_MAP.get(e.get("os_type"), e.get("os_type", "?")) for e in eps)
    by_status = Counter(e.get("endpoint_status", "?") for e in eps)
    by_op = Counter(e.get("operational_status", "?") for e in eps)
    ver_dist = Counter(e.get("endpoint_version", "?") for e in eps)
    connected = by_status.get("CONNECTED", 0)
    protected = by_op.get("PROTECTED", 0)
    content_fresh = sum(1 for e in eps if (now_days(e.get("last_content_update_time")) or 999) <= 7)
    up = sum(1 for e in eps if latest.get(OS_MAP.get(e.get("os_type"), "")) and
             vtuple(e.get("endpoint_version")) >= vtuple(latest.get(OS_MAP.get(e.get("os_type"), ""))))
    ep_issues = []
    for e in eps:
        probs = []
        if e.get("endpoint_status") != "CONNECTED": probs.append(e.get("endpoint_status", "?"))
        if e.get("operational_status") != "PROTECTED": probs.append(e.get("operational_status", "?"))
        osk = OS_MAP.get(e.get("os_type"), "")
        if latest.get(osk) and vtuple(e.get("endpoint_version")) < vtuple(latest.get(osk)): probs.append("agente atrasado")
        if (now_days(e.get("last_content_update_time")) or 999) > 7: probs.append("content atrasado")
        if probs:
            ep_issues.append((e.get("endpoint_name", "?"), osk or "?", e.get("endpoint_version", "?"), ", ".join(probs)))
    endpoints_full = [(e.get("endpoint_name", "?"), OS_MAP.get(e.get("os_type"), "?"),
                       e.get("endpoint_status", "?"), e.get("operational_status", "?"),
                       e.get("endpoint_version", "?"), e.get("assigned_prevention_policy", "-") or "-")
                      for e in eps]

    inc = d["incidents"]; ninc = len(inc) or 1
    res = lambda i: str(i.get("status", "")).startswith("resolved")
    inc_by_sev = Counter(i.get("severity", "?") for i in inc)
    inc_by_status = Counter(("resuelto" if res(i) else i.get("status", "?")) for i in inc)
    inc_resolved = sum(1 for i in inc if res(i))
    unassigned = sum(1 for i in inc if not i.get("assigned_user_mail"))
    open_hi = [i for i in inc if not res(i) and i.get("severity") in ("high", "critical")]
    open_hi_sorted = sorted(open_hi, key=lambda i: i.get("creation_time", 0))[:15]
    mt = [(i["resolved_timestamp"] - i["creation_time"]) / 3600000 for i in inc
          if res(i) and i.get("resolved_timestamp") and i.get("creation_time")]
    mttr = round(sorted(mt)[len(mt)//2], 1) if mt else None
    mitre = top_counter([m for i in inc for m in (i.get("mitre_tactics_ids_and_names") or [])], 12)
    techniques = top_counter([m for i in inc for m in (i.get("mitre_techniques_ids_and_names") or [])], 12)
    inc_sources = top_counter([s for i in inc for s in (i.get("incident_sources") or [])], 8)
    open_inc = [i for i in inc if not res(i)]
    aging = {"0–7 días": 0, "8–30 días": 0, "31–90 días": 0, ">90 días": 0}
    for i in open_inc:
        d0 = now_days(i.get("creation_time"))
        if d0 is None:
            continue
        k = "0–7 días" if d0 <= 7 else "8–30 días" if d0 <= 30 else "31–90 días" if d0 <= 90 else ">90 días"
        aging[k] += 1
    host_ct = Counter((h.split(":")[0] if isinstance(h, str) else "?") for i in inc for h in (i.get("hosts") or []))
    top_hosts = host_ct.most_common(10)

    al = d["alerts"]; nal = len(al) or 1
    al_by_sev = Counter(a.get("severity", "?") for a in al)
    al_by_cat = Counter(a.get("category", "?") for a in al)
    al_sources = top_counter([a.get("source") for a in al], 10)
    al_names = top_counter([a.get("name") for a in al], 12)
    def is_prev(x):
        return any(w in (x.get("action_pretty") or x.get("action") or "").lower() for w in ("prevent", "block"))
    prevented = sum(1 for a in al if is_prev(a))
    prev_by_mod = {}
    for a in al:
        mod = a.get("category") or a.get("alert_type") or a.get("source") or "?"
        e = prev_by_mod.setdefault(mod, [0, 0]); e[1] += 1; e[0] += 1 if is_prev(a) else 0
    prevention_modules = sorted([(k, v[0], v[1]) for k, v in prev_by_mod.items()], key=lambda x: -x[2])[:10]
    scripts = d["scripts"].get("total_count", 0) if isinstance(d["scripts"], dict) else 0

    def sc(v, g, y, hi=True):
        if v is None: return 0
        return (2 if v >= g else 1 if v >= y else 0) if hi else (2 if v <= g else 1 if v <= y else 0)

    domains = [
        ("Cobertura y salud de agentes", [
            ("Agentes conectados", pct(connected, total), sc(pct(connected, total), 90, 70), 3),
            ("Endpoints protegidos", pct(protected, total), sc(pct(protected, total), 95, 70), 3),
            ("Agentes en versión actual", pct(up, total), sc(pct(up, total), 90, 70), 2),
            ("Content actualizado", pct(content_fresh, total), sc(pct(content_fresh, total), 95, 80), 2),
        ]),
        ("Detección y respuesta", [
            ("Incidentes resueltos", pct(inc_resolved, ninc), sc(pct(inc_resolved, ninc), 70, 30), 3),
            ("Incidentes high/critical abiertos", len(open_hi), sc(len(open_hi), 0, 10, False), 3),
            ("Incidentes asignados", pct(ninc - unassigned, ninc), sc(pct(ninc - unassigned, ninc), 70, 40), 2),
            ("MTTR mediano (h)", mttr, sc(mttr if mttr is not None else 999, 24, 72, False), 2),
        ]),
        ("Alertas y prevención", [
            ("Acciones en modo bloqueo", pct(prevented, nal), sc(pct(prevented, nal), 50, 20), 2),
            ("Alertas críticas", al_by_sev.get("critical", 0), sc(al_by_sev.get("critical", 0), 0, 20, False), 2),
        ]),
        ("Automatización e higiene", [
            ("Scripts / automatización", scripts, sc(scripts, 5, 1), 2),
        ]),
    ]
    dscores = []
    for name, checks in domains:
        maxp = sum(w * 2 for *_, w in checks); got = sum(c[2] * c[3] for c in checks)
        dscores.append((name, round(pct(got, maxp), 1), checks))
    overall = round(sum(s for _, s, _ in dscores) / len(dscores), 1)
    level = ("Óptimo" if overall >= 90 else "Avanzado" if overall >= 75 else "Intermedio" if overall >= 60
             else "Básico" if overall >= 40 else "Inicial")

    # Riesgos clave (top hallazgos)
    risks = []
    if pct(connected, total) < 90: risks.append(("Cobertura de agentes deficiente", f"Solo {connected}/{total} agentes conectados ({pct(connected,total)}%).", "Alta"))
    if len(open_hi) > 10: risks.append(("Incidentes críticos sin atender", f"{len(open_hi)} incidentes high/critical abiertos.", "Alta"))
    if pct(up, total) < 70: risks.append(("Agentes desactualizados", f"{up}/{total} en versión actual ({pct(up,total)}%).", "Media"))
    if pct(prevented, nal) < 20: risks.append(("Postura mayormente en detección", f"Solo {pct(prevented,nal)}% de alertas en modo bloqueo.", "Alta"))
    if unassigned > ninc * 0.5: risks.append(("Incidentes sin responsable", f"{unassigned}/{ninc} incidentes sin asignar.", "Media"))
    if content_fresh < total * 0.8: risks.append(("Content desactualizado", f"{content_fresh}/{total} con content al día.", "Media"))

    remediation = []
    for dn, dsc, checks in dscores:
        for cname, val, s, w in checks:
            if s < 2:
                pr = "Alta" if (s == 0 and w == 3) else "Media" if s == 0 else "Baja"
                remediation.append((pr, dn, cname, val))
    remediation.sort(key=lambda r: {"Alta": 0, "Media": 1, "Baja": 2}[r[0]])

    return dict(total=len(eps), by_os=by_os, by_status=by_status, by_op=by_op, ver_dist=ver_dist,
                connected=connected, protected=protected, up=up, content_fresh=content_fresh, latest=latest,
                ep_issues=ep_issues, ninc=len(inc), inc_by_sev=inc_by_sev, inc_by_status=inc_by_status,
                inc_resolved=inc_resolved, unassigned=unassigned, open_hi=open_hi, open_hi_list=open_hi_sorted,
                mttr=mttr, mitre=mitre, inc_sources=inc_sources, nal=len(al), al_by_sev=al_by_sev,
                al_by_cat=al_by_cat, al_sources=al_sources, al_names=al_names, prevented=prevented,
                scripts=scripts, dscores=dscores, overall=overall, level=level, risks=risks,
                remediation=remediation, techniques=techniques, endpoints_full=endpoints_full,
                aging=aging, top_hosts=top_hosts, prevention_modules=prevention_modules)


def col(s):
    return "#f85149" if s < 40 else "#d29922" if s < 75 else "#3fb950"

def scorebadge(s):
    c = {0: "#f85149", 1: "#d29922", 2: "#3fb950"}.get(s, "#8b949e")
    return f'<span style="color:{c};font-weight:700">{s}</span>'

_PCT_KEYS = ("conectados", "protegidos", "versión", "version", "content", "resueltos",
             "asignados", "bloqueo", "edr", "actualizad")
def fmt_val(cname, v):
    if not isinstance(v, (int, float)):
        return "N/D" if v is None else str(v)
    n = cname.lower()
    if any(k in n for k in _PCT_KEYS):
        return f"{v}%"
    if "mttr" in n:
        return f"{v} h"
    return str(int(v)) if float(v).is_integer() else str(v)

# Objetivo (best practice PANW) por control — el "a dónde queremos llegar".
TARGETS = {
    "Agentes conectados": "≥ 90%", "Endpoints protegidos": "≥ 95%",
    "Agentes en versión actual": "≥ 90%", "Content actualizado": "≥ 95%",
    "Incidentes resueltos": "≥ 70%", "Incidentes high/critical abiertos": "0",
    "Incidentes asignados": "≥ 70%", "MTTR mediano (h)": "≤ 24 h",
    "Acciones en modo bloqueo": "≥ 50%", "Alertas críticas": "minimizar",
    "Scripts / automatización": "≥ 5",
}
TARGET_MATURITY = 75  # objetivo global: nivel Avanzado

# Script (string normal, sin f-string) para descargar el HTML interactivo tal cual.
DLSCRIPT = """<script>
function descargarHTML(){
  var h = '<!DOCTYPE html>\\n' + document.documentElement.outerHTML;
  var b = new Blob([h], {type:'text/html;charset=utf-8'});
  var a = document.createElement('a');
  a.href = URL.createObjectURL(b);
  a.download = 'reporte-madurez-cortex.html';
  document.body.appendChild(a); a.click();
  setTimeout(function(){ a.remove(); }, 500);
}
</script>"""

def bars(counter, palette=None):
    items = counter.most_common() if isinstance(counter, Counter) else counter
    if not items: return "<p style='color:#8b949e'>Sin datos</p>"
    mx = max(v for _, v in items) or 1
    out = ""
    for k, v in items:
        c = (palette or {}).get(str(k).lower(), "#58a6ff")
        w = max(3, round(100 * v / mx))
        out += f"<div class='b'><span class='bl'>{esc(str(k))}</span><span class='bt'><span class='bf' style='width:{w}%;background:{c}'></span></span><span class='bv'>{v}</span></div>"
    return out

def table(headers, rows, empty="Sin registros"):
    if not rows: return f"<p style='color:#8b949e;font-size:13px'>{empty}</p>"
    h = "".join(f"<th>{esc(x)}</th>" for x in headers)
    b = "".join("<tr>" + "".join(f"<td>{esc(str(c))}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table class='t'><thead><tr>{h}</tr></thead><tbody>{b}</tbody></table>"

SEVCOL = {"critical": "#f85149", "high": "#fb923c", "medium": "#d29922", "low": "#3fb950",
          "informational": "#58a6ff", "connected": "#3fb950", "lost": "#f85149",
          "disconnected": "#d29922", "protected": "#3fb950", "partially_protected": "#d29922",
          "unprotected": "#f85149"}

def render(a, meta):
    dcards = "".join(f"""<div class="dcard"><div class="dc-name">{esc(n)}</div>
      <div class="dc-score" style="color:{col(s)}">{s}%</div>
      <div class="dc-bar"><span style="width:{s}%;background:{col(s)}"></span></div></div>""" for n, s, _ in a["dscores"])

    risk_rows = "".join(f"""<tr><td><span class="pill pill-{r[2].lower()}">{esc(r[2])}</span></td>
      <td><b>{esc(r[0])}</b></td><td>{esc(r[1])}</td></tr>""" for r in a["risks"]) or "<tr><td colspan=3 style='color:#8b949e'>Sin riesgos mayores detectados</td></tr>"

    rem_rows = [(r[0], r[1], r[2], fmt_val(r[2], r[3])) for r in a["remediation"]]

    open_rows = [(esc(i.get("incident_name", "?"))[:60], i.get("severity", "?"),
                  round((datetime.now(timezone.utc).timestamp() - i.get("creation_time", 0) / 1000) / 86400, 1),
                  (i.get("hosts") or ["-"])[0].split(":")[0][:28]) for i in a["open_hi_list"]]
    open_all_rows = [(esc(i.get("incident_name", "?"))[:70], i.get("severity", "?"),
                      round((datetime.now(timezone.utc).timestamp() - i.get("creation_time", 0) / 1000) / 86400, 1),
                      (i.get("hosts") or ["-"])[0].split(":")[0][:28]) for i in a["open_hi"]]

    csf_map = {"Identify": ["Cobertura y salud de agentes"],
               "Protect": ["Cobertura y salud de agentes", "Alertas y prevención"],
               "Detect": ["Detección y respuesta", "Alertas y prevención"],
               "Respond": ["Detección y respuesta", "Automatización e higiene"],
               "Recover": ["Automatización e higiene"]}
    dmap = {n: s for n, s, _ in a["dscores"]}
    csf = [(fn, round(sum(dmap.get(d, 0) for d in ds) / len(ds), 1)) for fn, ds in csf_map.items()]
    csf_cards = "".join(f'<div class="dcard"><div class="dc-name">{fn}</div><div class="dc-score" style="color:{col(v)}">{v}%</div><div class="dc-bar"><span style="width:{v}%;background:{col(v)}"></span></div></div>' for fn, v in csf)

    def proj(pred):
        ds = []
        for n, _, checks in a["dscores"]:
            maxp = sum(w * 2 for *_, w in checks)
            got = sum((2 if pred(c) else c[2]) * c[3] for c in checks)
            ds.append(pct(got, maxp))
        return round(sum(ds) / len(ds), 1)
    proj_alta = proj(lambda c: c[2] == 0 and c[3] == 3)

    TACT = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
            "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery",
            "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"]
    seen_txt = " ".join(t for t, _ in a["mitre"]).lower()
    mitre_cells = "".join(f'<div class="mt {"on" if tt.lower() in seen_txt else "off"}">{esc(tt)}</div>' for tt in TACT)
    covered = sum(1 for tt in TACT if tt.lower() in seen_txt)

    noise = a["al_by_sev"].get("low", 0) + a["al_by_sev"].get("informational", 0)
    noise_pct = pct(noise, a["nal"])

    # Telemetría multi-fuente (pilar de madurez: ingesta de múltiples orígenes)
    CATS = {"Endpoint (XDR Agent)": ["agent", "xdr", "endpoint", "btp", "exploit", "malware", "wildfire", "traps"],
            "NGFW / Red": ["firewall", "ngfw", "pan-os", "panw", "network", "fw "],
            "Cloud": ["cloud", "ciem", "aws", "azure", "gcp", "prisma", "kubernet", "container", "s3"],
            "Identidad / ITDR": ["identity", "cie ", "itdr", "directory", "okta", "auth"],
            "Correo": ["email", "o365", "microsoft 365", "exchange", "mail"],
            "Analytics / BIOC": ["analytics", "bioc", "correlation", "ioc", "behavior", "ml "],
            "Terceros / SIEM": ["syslog", "third", "custom", "siem", "collector"]}
    src_all = Counter(dict(a["al_sources"])) + Counter(dict(a["inc_sources"]))
    cat_ct = {c: 0 for c in CATS}
    for s, v in src_all.items():
        sl = " " + str(s).lower() + " "
        for c, kws in CATS.items():
            if any(k in sl for k in kws):
                cat_ct[c] += v; break
    active_cats = [c for c, v in cat_ct.items() if v > 0]
    missing_cats = [c for c, v in cat_ct.items() if v == 0]
    multisrc_pct = pct(len(active_cats), len(CATS))
    active_src = Counter({c: v for c, v in cat_ct.items() if v > 0})

    def domain_checks_html(dn):
        for n, s, checks in a["dscores"]:
            if n == dn:
                rows = "".join(f"<tr><td>{esc(c[0])}</td><td>{esc(fmt_val(c[0], c[1]))}</td><td style='color:var(--accent)'>{esc(TARGETS.get(c[0], '—'))}</td><td>{scorebadge(c[2])}</td><td>{c[3]}</td></tr>" for c in checks)
                return (f'<details class="det"><summary>Ver controles evaluados de este dominio ({len(checks)})</summary>'
                        f'<div class="dc"><table class="t"><thead><tr><th>Control</th><th>Actual</th><th>Objetivo</th><th>Score</th><th>Peso</th></tr></thead>'
                        f'<tbody>{rows}</tbody></table></div></details>')
        return ""

    top_risk_txt = "; ".join(r[0].lower() for r in a["risks"][:3]) or "sin riesgos mayores"
    narrativa = (f"El tenant presenta una madurez <b>{a['level']}</b> ({a['overall']}%). "
                 f"Hay {a['connected']}/{a['total']} agentes conectados y {a['protected']}/{a['total']} protegidos; "
                 f"{len(a['open_hi'])} incidentes críticos/altos siguen abiertos y el MTTR mediano es de {a['mttr']} h. "
                 f"La postura es {'mayormente preventiva' if pct(a['prevented'], a['nal']) >= 50 else 'principalmente de detección'} "
                 f"({pct(a['prevented'], a['nal'])}% de acciones en bloqueo). Prioridades: {esc(top_risk_txt)}.")

    xql_html = ""
    sources = a.get("sources", {})
    active_sources = [category for category, info in sources.items() if info["active"] is True]
    empty_sources = [category for category, info in sources.items() if info["active"] is False]
    unverified_sources = [
        f"{category}: {info['error']}"
        for category, info in sources.items()
        if info["active"] is None
    ]
    if sources:
        xql_html = (
            "<p style='font-size:12.5px;color:var(--text2);margin-top:10px'>"
            "<b>Validación XQL de fuentes:</b> "
            f"<span style='color:#3fb950'>{esc(', '.join(active_sources)) or 'ninguna detectada'}</span>. "
            f"Sin filas detectadas: {esc(', '.join(empty_sources)) or '—'}."
        )
        if unverified_sources:
            xql_html += (
                "<br><b>Sin validar (no se deben interpretar como fuentes ausentes):</b> "
                + esc(" | ".join(unverified_sources))
            )
        xql_html += "</p>"

    aging_html = "".join(f"""<div class="b"><span class="bl">{esc(k)}</span>
      <span class="bt"><span class="bf" style="width:{pct(v, max(1, len(a['open_hi'])))}%;background:{'#f85149' if '90' in k or '31' in k else '#d29922' if '8' in k else '#3fb950'}">{v}</span></span></div>"""
      for k, v in a["aging"].items())

    # Recomendaciones / puntos de mejora (best practices PANW desde hallazgos reales)
    tt = a["total"] or 1
    recs = []
    def _r(p, area, find, act): recs.append((p, area, find, act))
    if pct(a["connected"], tt) < 90: _r("Alta", "Cobertura de agentes", f"{a['connected']}/{tt} conectados ({pct(a['connected'],tt)}%)", "Recuperar/reinstalar agentes LOST o desconectados y validar conectividad al tenant (proxy/URLs).")
    if pct(a["protected"], tt) < 95: _r("Alta", "Protección de endpoints", f"{a['protected']}/{tt} protegidos", "Revisar operational_status_details de los no-protegidos y corregir módulos/instalación.")
    if pct(a["up"], tt) < 90: _r("Media", "Versión de agente", f"{a['up']}/{tt} en versión actual", "Actualizar agentes a versión soportada; habilitar Agent Auto-Upgrade con delay ~15 días.")
    if pct(a["content_fresh"], tt) < 95: _r("Media", "Content", f"{a['content_fresh']}/{tt} al día", "Habilitar Content Auto-Update en modo inmediato en el perfil de agente.")
    if len(a["open_hi"]) > 10: _r("Alta", "Respuesta a incidentes", f"{len(a['open_hi'])} high/critical abiertos", "Definir proceso de triage y cierre; asignar responsable a cada caso; priorizar los más antiguos.")
    if a["mttr"] and a["mttr"] > 72: _r("Alta", "MTTR", f"MTTR mediano {a['mttr']} h", "Definir SLA de MTTR por severidad y automatizar la respuesta con playbooks.")
    if pct(a["prevented"], a["nal"]) < 50: _r("Alta", "Postura de prevención", f"{pct(a['prevented'],a['nal'])}% de acciones en bloqueo", "Migrar perfiles de Malware y Exploit a modo Block en producción (report solo por excepción).")
    if missing_cats: _r("Media", "Telemetría multi-fuente", f"Sin ingesta de: {', '.join(missing_cats[:4])}", "Integrar las fuentes faltantes (NGFW, cloud, correo, identidad) para detección multi-fuente.")
    if noise_pct > 40: _r("Media", "Ruido de alertas", f"{noise_pct}% de alertas low/info", "Afinar BIOC/exclusiones para reducir falsos positivos y priorizar por riesgo real.")
    if a["scripts"] < 5: _r("Baja", "Automatización", f"{a['scripts']} scripts", "Aprovechar scripts y playbooks para automatizar triage y respuesta.")
    order = {"Alta": 0, "Media": 1, "Baja": 2}
    recs.sort(key=lambda x: order[x[0]])
    recs_html = "".join(
        f'<div class="rec {r[0].lower()}"><div class="rec-h"><span class="pill pill-{r[0].lower()}">{r[0]}</span> <b>{esc(r[1])}</b></div>'
        f'<div class="rec-f">Hallazgo: {esc(r[2])}</div><div class="rec-a">→ {esc(r[3])}</div></div>' for r in recs
    ) or "<p style='color:var(--text2)'>Sin recomendaciones: el tenant cumple los umbrales evaluados. ✅</p>"

    users_section = ""
    if a.get("users"):
        u = a["users"]
        roles_bars = bars(Counter(dict(u["roles"])))
        urows = "".join(f"<tr><td>{esc(x[0])}</td><td>{esc(x[1])}</td><td>{esc(x[2])}</td><td>{esc(x[3])}</td></tr>" for x in u["rows"])
        users_section = (
            '<h2><span class="n">12</span>Usuarios &amp; Roles</h2><div class="section">'
            '<div class="kpi">'
            f'<div><div class="v">{u["count"]}</div><div class="l">Usuarios con acceso</div></div>'
            f'<div><div class="v" style="color:#f85149">{u["stale"]}</div><div class="l">Sin login &gt;90 días</div></div>'
            f'<div><div class="v">{len(u["roles"])}</div><div class="l">Roles distintos</div></div>'
            f'<div><div class="v">{u["sso"]}</div><div class="l">Vía SSO/SAML</div></div></div>'
            f'<h4>Distribución por rol</h4>{roles_bars}'
            f'<details class="det"><summary>Ver usuarios ({u["count"]})</summary><div class="dc">'
            f'<table class="t"><thead><tr><th>Usuario</th><th>Rol</th><th>Tipo</th><th>Último login</th></tr></thead>'
            f'<tbody>{urows}</tbody></table></div></details></div>')

    pol_ct = Counter(e[5] for e in a["endpoints_full"])
    policy_section = (
        '<h2><span class="n">13</span>Cobertura de políticas de prevención</h2><div class="section">'
        '<p style="font-size:13px;color:var(--text2)">Endpoints por política de prevención asignada. '
        'Los que están en política por defecto o sin asignar no siguen configuraciones personalizadas de best practice.</p>'
        f'{bars(pol_ct)}</div>')

    return f"""<!DOCTYPE html><html lang="es"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Reporte Corporativo — Cortex XDR</title><style>
:root{{--bg:#0d1117;--surface:#161b22;--surface2:#1c2333;--border:#30363d;--text:#e6edf3;--text2:#8b949e;--accent:#00c853}}
*{{box-sizing:border-box;margin:0;padding:0}}body{{font-family:'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--text);line-height:1.55;padding:0 0 60px}}
.wrap{{max-width:1080px;margin:0 auto;padding:0 32px}}
.cover{{background:linear-gradient(135deg,#0c1425,#12203a 55%,#1a2f52);padding:56px 0;margin-bottom:32px;border-bottom:2px solid var(--accent)}}
.cover .brand{{font-size:11px;letter-spacing:4px;text-transform:uppercase;color:var(--accent);font-weight:700}}
.cover h1{{font-size:34px;font-weight:900;margin:10px 0 6px}}.cover .meta{{color:var(--text2);font-size:14px}}
.cover .meta b{{color:var(--text)}}
h2{{font-size:20px;margin:38px 0 16px;padding-bottom:8px;border-bottom:1px solid var(--border)}}
h2 .n{{color:var(--accent);font-weight:900;margin-right:10px}}
.exec{{display:grid;grid-template-columns:220px 1fr;gap:28px;align-items:center;background:var(--surface);border:1px solid var(--border);border-radius:16px;padding:28px}}
.gauge{{text-align:center}}.gauge .num{{font-size:58px;font-weight:900;line-height:1}}.gauge .lvl{{font-size:16px;font-weight:700;margin-top:4px}}.gauge .cap{{font-size:12px;color:var(--text2)}}
.exec p{{font-size:14px;color:var(--text2)}}
.grid4{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-top:18px}}
.dcard{{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:16px}}
.dc-name{{font-size:12px;color:var(--text2);min-height:32px}}.dc-score{{font-size:26px;font-weight:800;margin:6px 0}}
.dc-bar{{height:6px;background:var(--surface2);border-radius:4px;overflow:hidden}}.dc-bar span{{display:block;height:100%}}
.section{{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:24px;margin-bottom:18px}}
.cols{{display:grid;grid-template-columns:1fr 1fr;gap:26px}}
.kpi{{display:flex;gap:20px;flex-wrap:wrap;margin-bottom:16px}}
.kpi div{{background:var(--surface2);border-radius:10px;padding:12px 18px;min-width:120px}}
.kpi .v{{font-size:24px;font-weight:800}}.kpi .l{{font-size:11px;color:var(--text2)}}
h4{{font-size:13px;color:var(--accent);margin:6px 0 10px;text-transform:uppercase;letter-spacing:.5px}}
.b{{display:flex;align-items:center;gap:10px;margin-bottom:7px;font-size:12px}}.bl{{width:150px;color:var(--text2);text-align:right;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.bt{{flex:1;height:16px;background:var(--surface2);border-radius:4px;overflow:hidden}}.bf{{display:block;height:100%}}.bv{{width:40px;font-weight:700}}
table.t{{width:100%;border-collapse:collapse;font-size:12.5px;margin-top:6px}}
table.t th{{text-align:left;color:var(--text2);text-transform:uppercase;font-size:10px;letter-spacing:.6px;padding:8px 10px;border-bottom:1px solid var(--border)}}
table.t td{{padding:8px 10px;border-bottom:1px solid var(--border)}}
.pill{{display:inline-block;padding:2px 9px;border-radius:20px;font-size:11px;font-weight:700}}
.pill-alta{{background:rgba(248,81,73,.15);color:#f85149}}.pill-media{{background:rgba(210,153,34,.15);color:#d29922}}.pill-baja{{background:rgba(88,166,255,.15);color:#58a6ff}}
.footer{{color:var(--text2);font-size:11px;text-align:center;margin-top:30px}}
.mtgrid{{display:grid;grid-template-columns:repeat(7,1fr);gap:6px;margin-top:8px}}
.mt{{padding:9px 6px;border-radius:6px;font-size:10px;text-align:center;font-weight:600}}
.mt.on{{background:rgba(0,200,83,.18);color:#3fb950;border:1px solid rgba(0,200,83,.4)}}
.mt.off{{background:var(--surface2);color:var(--text2);border:1px solid var(--border)}}
.printbtn{{position:fixed;top:14px;right:14px;z-index:9;background:var(--accent);color:#03210f;border:none;border-radius:8px;padding:9px 15px;font-weight:700;cursor:pointer}}
.uplift{{background:rgba(0,200,83,.08);border:1px solid rgba(0,200,83,.3);border-radius:10px;padding:14px 18px;margin-bottom:14px;font-size:14px}}
details.det{{margin-top:14px;border:1px solid var(--border);border-radius:8px;overflow:hidden}}
details.det summary{{cursor:pointer;padding:11px 15px;background:var(--surface2);font-size:13px;font-weight:700;color:var(--accent);list-style:none}}
details.det summary::-webkit-details-marker{{display:none}}
details.det summary::before{{content:'▸ ';color:var(--text2)}}
details.det[open] summary::before{{content:'▾ '}}
details.det .dc{{padding:12px 15px}}
.rec{{background:var(--surface2);border-radius:10px;padding:14px 16px;margin-bottom:10px;border-left:3px solid var(--border)}}
.rec.alta{{border-left-color:#f85149}}.rec.media{{border-left-color:#d29922}}.rec.baja{{border-left-color:#58a6ff}}
.rec-h{{font-size:14px;margin-bottom:4px}}.rec-f{{font-size:12.5px;color:var(--text2)}}.rec-a{{font-size:13px;margin-top:6px;color:var(--text)}}
@media print{{body{{background:#fff;color:#000}}.section,.exec,.dcard{{break-inside:avoid}}.printbtn{{display:none}}}}
</style></head><body>
<button class="printbtn" style="right:200px;background:#1c2333;color:#e6edf3;border:1px solid var(--border)" onclick="descargarHTML()">⬇ Descargar HTML</button>
<button class="printbtn" onclick="window.print()">⬇ Imprimir / PDF</button>
<div class="cover"><div class="wrap">
  <div class="brand">Palo Alto Networks · Cortex XDR</div>
  <h1>Reporte Corporativo de Madurez</h1>
  <div class="meta"><b>{esc(meta['customer'])}</b> &nbsp;·&nbsp; Tenant: {esc(meta['tenant'])} &nbsp;·&nbsp; {esc(meta['date'])} &nbsp;·&nbsp; Elaborado por: {esc(meta['engineer'])}</div>
</div></div>
<div class="wrap">

<h2><span class="n">01</span>Resumen ejecutivo</h2>
<div class="exec">
  <div class="gauge"><div class="num" style="color:{col(a['overall'])}">{a['overall']}%</div>
    <div class="lvl" style="color:{col(a['overall'])}">{a['level']}</div><div class="cap">Madurez global</div></div>
  <div><p>La evaluación automatizada del tenant <b>{esc(meta['tenant'])}</b> arroja un nivel de madurez <b style="color:{col(a['overall'])}">{a['level']}</b> ({a['overall']}%), sobre {a['total']} endpoints, {a['ninc']} incidentes y {a['nal']} alertas analizadas. A continuación se detallan los hallazgos por dominio, los riesgos priorizados y el plan de remediación recomendado.</p></div>
</div>
<div class="uplift" style="display:flex;justify-content:space-around;align-items:center;flex-wrap:wrap;gap:12px;margin-top:16px;text-align:center">
  <div><div style="font-size:11px;color:var(--text2)">DÓNDE ESTAMOS</div><div style="font-size:22px;font-weight:800;color:{col(a['overall'])}">{a['overall']}% · {a['level']}</div></div>
  <div style="font-size:22px;color:var(--accent)">▶</div>
  <div><div style="font-size:11px;color:var(--text2)">A DÓNDE QUEREMOS LLEGAR</div><div style="font-size:22px;font-weight:800;color:#3fb950">{TARGET_MATURITY}% · Avanzado</div></div>
  <div style="font-size:22px;color:var(--accent)">=</div>
  <div><div style="font-size:11px;color:var(--text2)">BRECHA</div><div style="font-size:22px;font-weight:800;color:#d29922">{round(max(0, TARGET_MATURITY - a['overall']), 1)} pts</div></div>
</div>
<div class="section" style="margin-top:16px"><h4>Hallazgos clave</h4><p style="font-size:14px">{narrativa}</p></div>
<div class="grid4">{dcards}</div>

<h2><span class="n">02</span>Riesgos clave</h2>
<div class="section">
  <table class="t"><thead><tr><th>Prioridad</th><th>Riesgo</th><th>Detalle</th></tr></thead><tbody>{risk_rows}</tbody></table>
</div>

<h2><span class="n">03</span>Cobertura y salud de agentes</h2>
<div class="section">
  <div class="kpi">
    <div><div class="v">{a['total']}</div><div class="l">Endpoints</div></div>
    <div><div class="v" style="color:{col(pct(a['connected'],a['total']))}">{pct(a['connected'],a['total'])}%</div><div class="l">Conectados</div></div>
    <div><div class="v" style="color:{col(pct(a['protected'],a['total']))}">{pct(a['protected'],a['total'])}%</div><div class="l">Protegidos</div></div>
    <div><div class="v" style="color:{col(pct(a['up'],a['total']))}">{pct(a['up'],a['total'])}%</div><div class="l">Versión actual</div></div>
    <div><div class="v" style="color:{col(pct(a['content_fresh'],a['total']))}">{pct(a['content_fresh'],a['total'])}%</div><div class="l">Content al día</div></div>
  </div>
  <div class="cols">
    <div><h4>Por sistema operativo</h4>{bars(a['by_os'])}<h4 style="margin-top:16px">Estado de conexión</h4>{bars(a['by_status'],SEVCOL)}</div>
    <div><h4>Estado operacional</h4>{bars(a['by_op'],SEVCOL)}<h4 style="margin-top:16px">Distribución de versiones de agente</h4>{bars(a['ver_dist'])}</div>
  </div>
  <details class="det" style="margin-top:18px"><summary>Endpoints con hallazgos ({len(a['ep_issues'])})</summary>
    <div class="dc">{table(["Endpoint","OS","Versión","Hallazgos"], a['ep_issues'], "Todos los endpoints en buen estado")}</div>
  </details>
  <details class="det"><summary>Ver TODOS los endpoints ({a['total']}) con política de prevención asignada</summary>
    <div class="dc">{table(["Endpoint","OS","Conexión","Protección","Versión","Política prevención"], a['endpoints_full'])}</div>
  </details>
  {domain_checks_html("Cobertura y salud de agentes")}
</div>

<h2><span class="n">04</span>Detección y respuesta a incidentes</h2>
<div class="section">
  <div class="kpi">
    <div><div class="v">{a['ninc']}</div><div class="l">Incidentes</div></div>
    <div><div class="v" style="color:{col(pct(a['inc_resolved'],a['ninc']))}">{pct(a['inc_resolved'],a['ninc'])}%</div><div class="l">Resueltos</div></div>
    <div><div class="v" style="color:#f85149">{len(a['open_hi'])}</div><div class="l">High/Critical abiertos</div></div>
    <div><div class="v">{a['unassigned']}</div><div class="l">Sin asignar</div></div>
    <div><div class="v">{a['mttr'] if a['mttr'] is not None else 'N/D'}</div><div class="l">MTTR mediano (h)</div></div>
  </div>
  <div class="cols">
    <div><h4>Por severidad</h4>{bars(a['inc_by_sev'],SEVCOL)}<h4 style="margin-top:16px">Por estado</h4>{bars(a['inc_by_status'])}</div>
    <div><h4>Tácticas MITRE ATT&CK más frecuentes</h4>{bars(Counter(dict(a['mitre'])))}<h4 style="margin-top:16px">Fuentes de incidentes</h4>{bars(Counter(dict(a['inc_sources'])))}</div>
  </div>
  <h4 style="margin-top:18px">Incidentes críticos/altos abiertos más antiguos</h4>
  {table(["Incidente","Severidad","Edad (días)","Host"], open_rows, "Sin incidentes críticos abiertos")}
  <details class="det"><summary>Ver TODOS los incidentes high/critical abiertos ({len(a['open_hi'])})</summary>
    <div class="dc">{table(["Incidente","Severidad","Edad (días)","Host"], open_all_rows, "Ninguno")}</div>
  </details>
  <div class="cols" style="margin-top:16px">
    <div><h4>Antigüedad de incidentes abiertos</h4>{aging_html}</div>
    <div><h4>Hosts más afectados</h4>{table(["Host","Incidentes"], a['top_hosts'], "Sin datos")}</div>
  </div>
  {domain_checks_html("Detección y respuesta")}
</div>

<h2><span class="n">05</span>Alertas y postura de prevención</h2>
<div class="section">
  <div class="kpi">
    <div><div class="v">{a['nal']}</div><div class="l">Alertas (muestra)</div></div>
    <div><div class="v" style="color:{col(pct(a['prevented'],a['nal']))}">{pct(a['prevented'],a['nal'])}%</div><div class="l">En modo bloqueo</div></div>
    <div><div class="v" style="color:#f85149">{a['al_by_sev'].get('critical',0)}</div><div class="l">Críticas</div></div>
    <div><div class="v" style="color:#fb923c">{a['al_by_sev'].get('high',0)}</div><div class="l">Altas</div></div>
  </div>
  <div class="cols">
    <div><h4>Por severidad</h4>{bars(a['al_by_sev'],SEVCOL)}<h4 style="margin-top:16px">Por categoría</h4>{bars(a['al_by_cat'])}</div>
    <div><h4>Principales fuentes de alerta</h4>{bars(Counter(dict(a['al_sources'])))}</div>
  </div>
  <h4 style="margin-top:18px">Alertas más frecuentes</h4>
  {table(["Alerta","Veces"], [(esc(n)[:80], v) for n,v in a['al_names']], "Sin alertas")}
  <h4 style="margin-top:18px">Prevención por módulo/categoría — Block vs Detect</h4>
  <p style="font-size:12px;color:var(--text2)">% en bloqueo = acciones prevenidas/bloqueadas sobre el total de ese módulo. Bajo = perfil en modo solo-detección.</p>
  {table(["Módulo / Categoría","Alertas","En bloqueo","% bloqueo"], [(str(k), tot, blk, f"{pct(blk, tot)}%") for k, blk, tot in a['prevention_modules']], "Sin datos")}
  {domain_checks_html("Alertas y prevención")}
</div>

<h2><span class="n">06</span>Telemetría e ingesta multi-fuente</h2>
<div class="section">
  <p style="font-size:13px;color:var(--text2);margin-bottom:6px">Orígenes de telemetría con alertas/incidentes observados: <b style="color:{col(multisrc_pct)}">{len(active_cats)}/{len(CATS)}</b> categorías. La madurez requiere ingesta de múltiples fuentes (endpoints, NGFW, cloud, identidad, correo, terceros).</p>
  {bars(active_src)}
  <p style="font-size:12px;color:var(--text2);margin-top:10px">Fuentes sin telemetría observada (validar si aplican al cliente e integrarlas): <b>{esc(", ".join(missing_cats)) or "ninguna"}</b>.</p>
  {xql_html}
</div>

<h2><span class="n">07</span>Cobertura MITRE ATT&CK</h2>
<div class="section">
  <p style="font-size:13px;color:var(--text2);margin-bottom:6px">Tácticas con detecciones observadas en los incidentes del tenant: <b style="color:{col(pct(covered,14))}">{covered}/14</b>.</p>
  <div class="mtgrid">{mitre_cells}</div>
  <h4 style="margin-top:16px">Técnicas más frecuentes</h4>
  {bars(Counter(dict(a['techniques'])))}
</div>

<h2><span class="n">08</span>Análisis de ruido de alertas</h2>
<div class="section">
  <div class="kpi">
    <div><div class="v">{a['nal']}</div><div class="l">Alertas (muestra)</div></div>
    <div><div class="v" style="color:{col(100-noise_pct)}">{noise_pct}%</div><div class="l">Ruido (low/info)</div></div>
    <div><div class="v">{len(a['al_sources'])}</div><div class="l">Fuentes distintas</div></div>
  </div>
  <p style="font-size:13px;color:var(--text2)">Fuentes/reglas con mayor volumen — candidatas a afinamiento o exclusión (volumen ≠ riesgo):</p>
  {bars(Counter(dict(a['al_sources'])))}
  <p style="font-size:12px;color:var(--text2);margin-top:10px">Recomendación: crear exclusiones/afinar BIOC para las fuentes benignas de alto volumen y priorizar por severidad real, no por cantidad.</p>
</div>

<h2><span class="n">09</span>Adopción de capacidades y licencias</h2>
<div class="section">
  <div class="kpi">
    <div><div class="v">{a['total']}</div><div class="l">Endpoints con agente</div></div>
    <div><div class="v" style="color:{col(pct(a['content_fresh'],a['total']))}">{pct(a['content_fresh'],a['total'])}%</div><div class="l">Content activo</div></div>
    <div><div class="v">{a['scripts']}</div><div class="l">Scripts / automatización</div></div>
  </div>
  <p style="font-size:13px;color:var(--text2)">Capacidades a validar contra el entitlement del cliente (posible sub-utilización): <b>Host Insights</b> (vulnerabilidades), <b>Forensics</b>, <b>Identity Analytics / ITDR</b>, <b>XDR Collector</b> (ingesta de logs), <b>Analytics Engine</b>. Si están licenciadas y no activas, representan valor pagado sin usar.</p>
</div>

<h2><span class="n">10</span>Cobertura NIST CSF</h2>
<div class="section">
  <p style="font-size:13px;color:var(--text2);margin-bottom:12px">Madurez mapeada a las funciones del NIST Cybersecurity Framework:</p>
  <div class="grid4" style="grid-template-columns:repeat(5,1fr)">{csf_cards}</div>
</div>

<h2><span class="n">11</span>Roadmap de remediación priorizado</h2>
<div class="section">
  <div class="uplift">📈 Atendiendo las acciones de <b>prioridad Alta</b>, la madurez global proyectada sube de <b style="color:{col(a['overall'])}">{a['overall']}%</b> a <b style="color:{col(proj_alta)}">{proj_alta}%</b>.</div>
  {table(["Prioridad","Dominio","Acción recomendada","Valor actual"],
         [("__PILL__"+r[0], r[1], r[2], r[3]) for r in rem_rows], "Sin acciones pendientes")}
</div>

{users_section}
{policy_section}
<h2><span class="n">14</span>Recomendaciones y puntos de mejora</h2>
<div class="section">{recs_html}</div>

<div class="footer">Generado automáticamente desde la API de Cortex XDR · Procesamiento local · {esc(meta['date'])}<br>
Alcance: hasta {meta['collection_cap']:,} registros por colección, ordenados por fecha de creación más reciente primero cuando la API lo permite.
{('Datos reutilizados del ' + esc(meta['data_collected_at'])) if meta['reused_cache'] else 'Datos consultados durante esta ejecución.'}
Build: {esc(meta['build_revision'])}<br>
Validado con datos reales del tenant (endpoints, incidentes, alertas, estado por módulo). Para el checklist completo de 81 controles ver el Healthcheck interactivo.</div>
</div>
__DLSCRIPT__
</body></html>""".replace("__PILL__Alta", "<span class='pill pill-alta'>Alta</span>").replace("__PILL__Media", "<span class='pill pill-media'>Media</span>").replace("__PILL__Baja", "<span class='pill pill-baja'>Baja</span>").replace("__DLSCRIPT__", DLSCRIPT)


def main():
    cap = requested_collection_cap()
    data, _, reused_cache = load_or_collect_raw_data(
        cap,
        use_cache=os.environ.get("USE_CACHE") == "1",
    )
    a = analyze(data)
    import xql
    a["sources"] = xql.load_or_discover_sources(reuse_cache=reused_cache)

    # Usuarios & Roles (solo si la key tiene permiso RBAC; si no, se omite la sección)
    a["users"] = None
    try:
        from cortex_assessment import api as cxapi
        import time as _t
        rep = cxapi("/public_api/v1/rbac/get_users/", {"request_data": {}})
        users = rep if isinstance(rep, list) else (rep.get("reply") or rep.get("data") or [])
        if isinstance(users, list) and users:
            now_ms = _t.time() * 1000
            def _stale(u):
                ll = u.get("last_logged_in")
                return (not ll) or (isinstance(ll, (int, float)) and (now_ms - ll) / 86400000 > 90)
            roles = Counter((u.get("role_name") or "?") for u in users)
            a["users"] = {
                "count": len(users),
                "stale": sum(1 for u in users if _stale(u)),
                "sso": sum(1 for u in users if any(k in str(u.get("user_type") or "").lower() for k in ("saml", "sso"))),
                "roles": roles.most_common(),
                "rows": [((u.get("user_email") or "?"), (u.get("role_name") or "?"), (u.get("user_type") or "?"),
                          "nunca" if not u.get("last_logged_in") else f"{round((now_ms - u['last_logged_in']) / 86400000)} d")
                         for u in users],
            }
    except Exception:
        pass

    meta = dict(date=datetime.now().strftime("%d/%m/%Y %H:%M"),
                customer=os.environ.get("CLIENTE", "Cliente de prueba"),
                tenant=os.environ.get("CORTEX_FQDN", "").replace("https://", "") or "tenant",
                engineer=os.environ.get("INGENIERO", "David Martínez"),
                collection_cap=cap,
                data_collected_at=data.get("_collection", {}).get("collected_at", ""),
                reused_cache=reused_cache,
                build_revision=os.environ.get("BUILD_REVISION", "unknown"))
    os.makedirs(os.path.join(ROOT, "out"), exist_ok=True)
    with open(os.path.join(ROOT, "out", "corporate_report.html"), "w", encoding="utf-8") as f:
        f.write(render(a, meta))
    if not reused_cache:
        clear_alert_checkpoint()
    print(f"✅ Reporte corporativo: madurez {a['overall']}% ({a['level']})")
    print("Archivo: out/corporate_report.html")


if __name__ == "__main__":
    main()
