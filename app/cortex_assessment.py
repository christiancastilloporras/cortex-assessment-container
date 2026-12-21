"""
Cortex XDR — Super Assessment de Madurez
Jala datos reales del tenant por API, evalúa dimensiones de madurez con checks
auto-puntuados (0/1/2) y genera un reporte HTML interactivo auto-llenado.

Uso:  python3 cortex_assessment.py            (usa .env)
Salida: out/assessment.html  +  out/data.json
Solo librería estándar de Python (sin pip).
"""
import hashlib, json, secrets, string, time, ssl, urllib.request, urllib.error, os, html, http.client, math, gzip
import zlib
from datetime import datetime, timezone
from cortex_api import CortexAPIError, post_json, response_error_detail
from email.utils import parsedate_to_datetime

ROOT = os.path.dirname(os.path.abspath(__file__))
API_MAX_ATTEMPTS = 3
API_RETRY_MAX_DELAY = 15
INCIDENT_PAGE_SIZE = 1000
INCIDENT_DEFAULT_PAGE_SIZE = 100
ALERT_PAGE_SIZE = 100
ALERT_REQUEST_TIMEOUT = 120
ALERT_CHECKPOINT_TTL = 24 * 60 * 60
ALERTS_CHECKPOINT = os.path.join(ROOT, "out", ".alerts_checkpoint.json.gz")

def load_env(path):
    env = {}
    for l in open(path):
        l = l.strip()
        if l and "=" in l and not l.startswith("#"):
            k, v = l.split("=", 1); env[k.strip()] = v.strip()
    return env

E = load_env(os.environ.get("CORTEX_ENV_FILE", os.path.join(ROOT, ".env")))
KEY, KID, BASE = E["CORTEX_API_KEY"], E["CORTEX_API_KEY_ID"], E["CORTEX_FQDN"].rstrip("/")

def _headers():
    n = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(64))
    ts = str(int(time.time()) * 1000)
    d = hashlib.sha256((KEY + n + ts).encode()).hexdigest()
    return {"x-xdr-timestamp": ts, "x-xdr-nonce": n, "x-xdr-auth-id": KID,
            "Authorization": d, "Content-Type": "application/json"}

def api(path, body, timeout=60):
    try:
        status, response = post_json(BASE, KID, KEY, path, body, timeout=timeout)
    except CortexAPIError as error:
        raise RuntimeError(str(error)) from error
    if status != 200:
        raise RuntimeError(
            f"Cortex API request to {path} failed with HTTP {status}: "
            f"{response_error_detail(response)}"
        )
    if not isinstance(response, dict) or "reply" not in response:
        raise RuntimeError(f"Cortex API request to {path} returned an invalid response.")
    return response["reply"]

def paged(
    path,
    key,
    cap=4000,
    size=100,
    initial_page=None,
    total_count=None,
    timeout=60,
    on_page=None,
):
    out = list(initial_page or [])[:cap]
    frm = len(out)
    request_size = size
    minimum_request_size = min(size, INCIDENT_DEFAULT_PAGE_SIZE)
    request_number = 0
    known_total = total_count
    if total_count is not None:
        target = min(total_count, cap)
    else:
        target = cap

    while frm < cap and len(out) < target:
        page_to = min(frm + request_size, cap)
        request_number += 1
        print(
            f"Cortex API: fetching {key} batch {request_number} "
            f"(search_from={frm}, search_to={page_to}; "
            f"{len(out)}/{target} collected, requesting up to {request_size})."
        )
        try:
            request_body = {"request_data": {"search_from": frm, "search_to": page_to}}
            if timeout == 60:
                rep = api(path, request_body)
            else:
                rep = api(path, request_body, timeout=timeout)
        except RuntimeError as error:
            if request_size > minimum_request_size and any(
                f"HTTP {status}" in str(error) for status in (400, 413)
            ):
                request_size = max(minimum_request_size, request_size // 2)
                print(
                    f"WARNING: Cortex rejected the requested {key} range; "
                    f"retrying the same offset with request size {request_size}."
                )
                continue
            raise RuntimeError(
                f"Failed fetching {key} page at search_from={frm}, "
                f"search_to={page_to}: {error}"
            ) from error
        chunk = rep.get(key, []) if isinstance(rep, dict) else rep
        if not isinstance(chunk, list):
            raise RuntimeError(f"Cortex API returned an invalid {key} page.")
        if not chunk:
            print(f"Cortex API: {key} returned no records at offset {frm}; stopping pagination.")
            break
        out.extend(chunk)
        total = rep.get("total_count", len(out)) if isinstance(rep, dict) else len(out)
        known_total = total
        target = min(total, cap)
        print(
            f"Cortex API: {key} batch {request_number} returned "
            f"{len(chunk)} records; collected {min(len(out), target)}/{target} "
            f"(API total {total})."
        )
        if on_page is not None:
            on_page(frm, chunk, total, out)
        if len(out) >= total or len(out) >= cap:
            break
        if len(chunk) < request_size:
            request_size = max(1, len(chunk))
            print(
                f"Cortex API: {key} returned a smaller batch than requested; "
                f"continuing with request size {request_size}."
            )
        frm += len(chunk)
        time.sleep(0.2)

    if known_total is not None and known_total > cap and len(out) >= cap:
        print(
            f"WARNING: Reached the {cap}-record {key} cap; "
            f"{known_total - cap} of {known_total} records were not fetched."
        )
    return out[:cap]

def collect_incidents(cap=10000, size=INCIDENT_PAGE_SIZE):
    """Fetch incidents in one response when supported, otherwise paginate."""
    path = "/public_api/v1/incidents/get_incidents/"
    print("Cortex API: requesting all incidents in one response.")
    try:
        response = api(path, {"request_data": {}})
    except RuntimeError as error:
        raise RuntimeError(f"Failed fetching incidents: {error}") from error

    incidents = response.get("incidents", []) if isinstance(response, dict) else []
    if not isinstance(incidents, list):
        raise RuntimeError("Cortex API returned an invalid incidents list.")
    total = response.get("total_count", len(incidents)) if isinstance(response, dict) else len(incidents)
    if len(incidents) >= min(total, cap):
        return incidents[:cap]

    target = min(total, cap)
    print(
        f"Cortex API returned {len(incidents)} of {total} incidents. "
        f"Paginating up to {target}; the first {len(incidents)} records are already collected."
    )
    if len(incidents) == INCIDENT_DEFAULT_PAGE_SIZE:
        return paged(
            path,
            "incidents",
            cap=cap,
            size=size,
            initial_page=incidents,
            total_count=total,
        )
    return paged(path, "incidents", cap=cap, size=size)

def _tenant_fingerprint():
    return hashlib.sha256(f"{BASE}\0{KID}".encode()).hexdigest()

def _load_alert_checkpoint(cap, size):
    if not os.path.isfile(ALERTS_CHECKPOINT):
        return [], None, None
    try:
        with gzip.open(ALERTS_CHECKPOINT, "rt", encoding="utf-8") as f:
            checkpoint = json.load(f)
    except (OSError, EOFError, UnicodeDecodeError, json.JSONDecodeError, zlib.error) as error:
        print(f"WARNING: Ignoring unreadable alert checkpoint: {error}")
        os.remove(ALERTS_CHECKPOINT)
        return [], None, None

    created_at = checkpoint.get("created_at") if isinstance(checkpoint, dict) else None
    total = checkpoint.get("total_count") if isinstance(checkpoint, dict) else None
    alerts = checkpoint.get("alerts") if isinstance(checkpoint, dict) else None
    valid = (
        isinstance(checkpoint, dict)
        and checkpoint.get("tenant") == _tenant_fingerprint()
        and checkpoint.get("cap") == cap
        and checkpoint.get("page_size") == size
        and isinstance(created_at, (int, float))
        and 0 <= time.time() - created_at < ALERT_CHECKPOINT_TTL
        and isinstance(total, int)
        and isinstance(alerts, list)
        and len(alerts) <= cap
    )
    if not valid:
        print("WARNING: Alert checkpoint is expired or belongs to different settings; starting fresh.")
        os.remove(ALERTS_CHECKPOINT)
        return [], None, None
    return alerts, total, created_at

def _save_alert_checkpoint(alerts, total, cap, size, created_at):
    os.makedirs(os.path.dirname(ALERTS_CHECKPOINT), exist_ok=True)
    temporary_path = ALERTS_CHECKPOINT + ".tmp"
    try:
        with gzip.open(temporary_path, "wt", encoding="utf-8") as f:
            json.dump(
                {
                    "tenant": _tenant_fingerprint(),
                    "created_at": created_at,
                    "cap": cap,
                    "page_size": size,
                    "total_count": total,
                    "alerts": alerts[:cap],
                },
                f,
                ensure_ascii=False,
            )
        os.replace(temporary_path, ALERTS_CHECKPOINT)
    finally:
        if os.path.exists(temporary_path):
            os.remove(temporary_path)

def clear_alert_checkpoint():
    if os.path.exists(ALERTS_CHECKPOINT):
        os.remove(ALERTS_CHECKPOINT)
        print("Cortex API: removed completed alert checkpoint.")

def collect_alerts(cap=10000, size=ALERT_PAGE_SIZE, timeout=ALERT_REQUEST_TIMEOUT):
    alerts, total, created_at = _load_alert_checkpoint(cap, size)
    if alerts:
        target = min(total, cap)
        print(
            f"Cortex API: resuming alert collection at search_from={len(alerts)} "
            f"({len(alerts)}/{target} already collected)."
        )
    else:
        created_at = time.time()
        print("Cortex API: starting alert collection.")

    def save_page(offset, chunk, total_count, collected):
        _save_alert_checkpoint(collected, total_count, cap, size, created_at)

    return paged(
        "/public_api/v1/alerts/get_alerts/",
        "alerts",
        cap=cap,
        size=size,
        initial_page=alerts,
        total_count=total,
        timeout=timeout,
        on_page=save_page,
    )

# ── Collect ─────────────────────────────────────────────────────────
def collect():
    print("Jalando endpoints…")
    endpoints = paged("/public_api/v1/endpoints/get_endpoint/", "endpoints", cap=10000)
    print(f"  {len(endpoints)} endpoints")
    print("Jalando incidentes…")
    incidents = collect_incidents(cap=10000)
    print(f"  {len(incidents)} incidentes")
    print("Jalando alertas…")
    alerts = collect_alerts(cap=10000)
    print(f"  {len(alerts)} alertas")
    print("Jalando versiones / scripts / device-control…")
    versions = api("/public_api/v1/distributions/get_versions/", {"request_data": {}})
    scripts = api("/public_api/v1/scripts/get_scripts/", {"request_data": {"filters": []}})
    dc = api("/public_api/v1/device_control/get_violations/", {"request_data": {"search_from": 0, "search_to": 1}})
    return dict(endpoints=endpoints, incidents=incidents, alerts=alerts, versions=versions,
                scripts=scripts, device_control=dc)

# ── Helpers ─────────────────────────────────────────────────────────
def vtuple(v):
    try:
        return tuple(int(x) for x in str(v).split("."))
    except Exception:
        return (0,)

OS_MAP = {"AGENT_OS_WINDOWS": "windows", "AGENT_OS_MAC": "macos", "AGENT_OS_LINUX": "linux"}

def latest_versions(versions):
    out = {}
    for osk in ("windows", "macos", "linux"):
        lst = [v for v in versions.get(osk, []) if v]
        out[osk] = max(lst, key=vtuple) if lst else None
    return out

def pct(a, b):
    return round(100 * a / b, 1) if b else 0.0

def days_since(ms):
    if not ms:
        return None
    return (datetime.now(timezone.utc).timestamp() - ms / 1000) / 86400

# ── Scoring ─────────────────────────────────────────────────────────
def score_thr(value, green, yellow, higher_better=True):
    """Return 0/1/2 comparing value to thresholds."""
    if value is None:
        return 0
    if higher_better:
        return 2 if value >= green else (1 if value >= yellow else 0)
    else:
        return 2 if value <= green else (1 if value <= yellow else 0)

def build_assessment(d):
    eps = d["endpoints"]
    total = len(eps)
    latest = latest_versions(d["versions"])

    connected = sum(1 for e in eps if e.get("endpoint_status") == "CONNECTED")
    protected = sum(1 for e in eps if e.get("operational_status") == "PROTECTED")
    scan_ok = sum(1 for e in eps if e.get("scan_status") == "SCAN_STATUS_SUCCESS")
    isolated = sum(1 for e in eps if e.get("is_isolated") == "AGENT_ISOLATED" or e.get("is_isolated") is True)

    up_to_date = 0
    for e in eps:
        osk = OS_MAP.get(e.get("os_type"), "")
        lv = latest.get(osk)
        if lv and vtuple(e.get("endpoint_version")) >= vtuple(lv):
            up_to_date += 1
    content_fresh = sum(1 for e in eps if (days_since(e.get("last_content_update_time")) or 999) <= 7)

    # Incidents
    inc = d["incidents"]
    ninc = len(inc)
    def resolved(i): return str(i.get("status", "")).startswith("resolved")
    inc_resolved = sum(1 for i in inc if resolved(i))
    open_high = sum(1 for i in inc if not resolved(i) and i.get("severity") in ("high", "critical"))
    assigned = sum(1 for i in inc if i.get("assigned_user_mail"))
    mttrs = []
    for i in inc:
        if resolved(i) and i.get("resolved_timestamp") and i.get("creation_time"):
            mttrs.append((i["resolved_timestamp"] - i["creation_time"]) / 3600000)
    mttr = round(sorted(mttrs)[len(mttrs) // 2], 1) if mttrs else None  # median hours

    # Alerts
    al = d["alerts"]
    nal = len(al)
    sev_ct = {s: 0 for s in ("critical", "high", "medium", "low", "informational")}
    for a in al:
        sev_ct[a.get("severity", "informational")] = sev_ct.get(a.get("severity", "informational"), 0) + 1
    def is_prevented(a):
        act = (a.get("action_pretty") or a.get("action") or "").lower()
        return "prevent" in act or "block" in act
    prevented = sum(1 for a in al if is_prevented(a))
    al_open_high = sum(1 for a in al if a.get("severity") in ("high", "critical") and str(a.get("resolution_status", "")).endswith("NEW"))

    scripts_n = d["scripts"].get("total_count", 0) if isinstance(d["scripts"], dict) else 0
    dc_used = (d["device_control"].get("total_count", 0) if isinstance(d["device_control"], dict) else 0)

    # Dimensions with auto-scored checks
    dims = []

    dims.append(("Cobertura y salud de agentes", "🛡️", [
        ("Agentes conectados", f"{connected}/{total} ({pct(connected,total)}%)",
         score_thr(pct(connected, total), 90, 70), 3,
         "Investiga agentes LOST/DISCONNECTED; reinstala o revisa conectividad."),
        ("Endpoints PROTECTED", f"{protected}/{total} ({pct(protected,total)}%)",
         score_thr(pct(protected, total), 95, 70), 3,
         "Revisa operational_status parcial/no protegido y corrige políticas/instalación."),
        ("Agente en versión actual", f"{up_to_date}/{total} ({pct(up_to_date,total)}%)",
         score_thr(pct(up_to_date, total), 90, 70), 2,
         f"Actualiza agentes atrasados. Última versión: {latest}."),
        ("Content actualizado (≤7 días)", f"{content_fresh}/{total} ({pct(content_fresh,total)}%)",
         score_thr(pct(content_fresh, total), 95, 80), 2,
         "Habilita/verifica actualización automática de content."),
        ("Scan exitoso", f"{scan_ok}/{total} ({pct(scan_ok,total)}%)",
         score_thr(pct(scan_ok, total), 80, 50), 1,
         "Programa/ejecuta scans; revisa fallos de escaneo."),
    ]))

    dims.append(("Respuesta a incidentes", "🚨", [
        ("Incidentes resueltos", f"{inc_resolved}/{ninc} ({pct(inc_resolved,ninc)}%)",
         score_thr(pct(inc_resolved, ninc), 70, 30), 3,
         "Cierra incidentes pendientes; define proceso de triage/cierre."),
        ("Incidentes high/critical abiertos", f"{open_high}",
         score_thr(open_high, 0, 5, higher_better=False), 3,
         "Prioriza y resuelve los incidentes críticos/altos abiertos."),
        ("Incidentes asignados", f"{assigned}/{ninc} ({pct(assigned,ninc)}%)",
         score_thr(pct(assigned, ninc), 70, 40), 2,
         "Asigna responsable a cada incidente para dar seguimiento."),
        ("MTTR mediano (horas)", f"{mttr if mttr is not None else 'N/D'}",
         score_thr(mttr if mttr is not None else 999, 24, 72, higher_better=False), 2,
         "Reduce el tiempo de resolución con playbooks y automatización."),
    ]))

    dims.append(("Alertas y prevención", "⚡", [
        ("Alertas críticas (muestra)", f"{sev_ct['critical']}",
         score_thr(sev_ct['critical'], 0, 10, higher_better=False), 2,
         "Atiende y ajusta reglas para reducir alertas críticas."),
        ("Alertas high (muestra)", f"{sev_ct['high']}",
         score_thr(sev_ct['high'], 20, 100, higher_better=False), 1,
         "Revisa fuentes de alto volumen; afina exclusiones/BIOC."),
        ("Acciones en prevención (bloqueo)", f"{prevented}/{nal} ({pct(prevented,nal)}%)",
         score_thr(pct(prevented, nal), 50, 20), 2,
         "Sube perfiles de Malware/Exploit a modo Bloqueo donde aplique."),
    ]))

    dims.append(("Automatización e higiene", "⚙️", [
        ("Scripts / automatización", f"{scripts_n} scripts",
         score_thr(scripts_n, 5, 1), 2,
         "Aprovecha scripts y playbooks para respuesta automatizada."),
        ("Endpoints aislados", f"{isolated}",
         2 if isolated == 0 else 1, 1,
         "Revisa endpoints aislados y su motivo."),
        ("Device Control en uso", f"{dc_used} violaciones",
         1, 1, "Si aplica al cliente, habilita y configura Device Control."),
    ]))

    # roll up
    result_dims = []
    for name, icon, checks in dims:
        maxp = sum(w * 2 for *_, w, _ in [(c[0], c[1], c[2], c[3], c[4]) for c in checks])
        got = sum(c[2] * c[3] for c in checks)
        result_dims.append(dict(name=name, icon=icon, checks=checks,
                                score=round(pct(got, maxp), 1)))
    overall = round(sum(x["score"] for x in result_dims) / len(result_dims), 1) if result_dims else 0

    def level(s):
        return ("Óptimo" if s >= 90 else "Avanzado" if s >= 75 else "Intermedio" if s >= 60
                else "Básico" if s >= 40 else "Inicial")

    return dict(total_endpoints=total, connected=connected, protected=protected,
                incidents=ninc, alerts_total_sampled=nal, latest=latest,
                dims=result_dims, overall=overall, level=level(overall),
                os_breakdown=os_breakdown(eps))

def os_breakdown(eps):
    b = {}
    for e in eps:
        k = OS_MAP.get(e.get("os_type"), e.get("os_type", "otro"))
        b[k] = b.get(k, 0) + 1
    return b

# ── HTML ────────────────────────────────────────────────────────────
def color(s):
    return "#f85149" if s < 40 else "#d29922" if s < 75 else "#3fb950"

def badge(sc):
    cls = {0: "score-0", 1: "score-1", 2: "score-2"}[sc]
    return f'<span class="score-badge {cls}">{sc}</span>'

def render(a, meta):
    esc = html.escape
    cards = "".join(f"""
      <div class="dash-card"><div class="dash-value">{v}</div><div class="dash-label">{esc(l)}</div></div>"""
      for l, v in [("Madurez global", f"{a['overall']}%"), ("Endpoints", a["total_endpoints"]),
                   ("Conectados", a["connected"]), ("Incidentes", a["incidents"])])

    bars = "".join(f"""
      <div class="chart-bar-container">
        <div class="chart-bar-label"><span>{d['icon']} {esc(d['name'])}</span><span>{d['score']}%</span></div>
        <div class="chart-bar"><div class="chart-bar-fill" style="width:{d['score']}%;background:{color(d['score'])}">{d['score']}%</div></div>
      </div>""" for d in a["dims"])

    mods = ""
    for d in a["dims"]:
        rows = "".join(f"""
          <tr><td class="td-item">{esc(c[0])}</td><td>{esc(str(c[1]))}</td><td>{badge(c[2])}</td>
          <td class="td-rec">{esc(c[4])}</td></tr>""" for c in d["checks"])
        mods += f"""
        <div class="module-section open">
          <div class="module-header" onclick="this.parentElement.classList.toggle('open')">
            <div class="module-header-left"><div class="module-icon" style="background:{color(d['score'])}">{d['icon']}</div>
              <div><div class="module-title">{esc(d['name'])}</div><div class="module-count">{len(d['checks'])} checks</div></div></div>
            <div class="module-header-right"><div class="module-pct" style="color:{color(d['score'])}">{d['score']}%</div><div class="module-chevron">▾</div></div>
          </div>
          <div class="module-body"><table class="check-table"><thead><tr>
            <th>Check</th><th>Valor real</th><th>Score</th><th>Recomendación</th></tr></thead>
            <tbody>{rows}</tbody></table></div>
        </div>"""

    osrows = " · ".join(f"{k}: {v}" for k, v in a["os_breakdown"].items())
    return f"""<!DOCTYPE html><html lang="es"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Cortex XDR — Assessment de Madurez</title><style>
:root{{--bg:#0d1117;--surface:#161b22;--surface2:#1c2333;--border:#30363d;--text:#e6edf3;--text2:#8b949e;--accent:#00c853;--green:#3fb950;--yellow:#d29922;--red:#f85149;}}
*{{margin:0;padding:0;box-sizing:border-box}}body{{font-family:'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--text);line-height:1.5;padding:30px 40px 80px;max-width:1100px;margin:0 auto}}
.header{{background:linear-gradient(135deg,#0c1425,#1a2a4a);border-radius:16px;padding:32px 36px;margin-bottom:24px;border:1px solid rgba(0,200,83,.2)}}
.header h1{{font-size:24px;font-weight:800}}.header h1 span{{color:var(--accent)}}.header p{{color:var(--text2);font-size:13px;margin-top:6px}}
.gauge{{display:flex;align-items:center;gap:20px;margin-top:18px}}
.gauge-num{{font-size:44px;font-weight:800;color:{color(a['overall'])}}}.gauge-lvl{{font-size:15px;font-weight:700;color:{color(a['overall'])}}}
.meta{{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:18px 24px;margin-bottom:24px;font-size:13px;color:var(--text2)}}
.meta b{{color:var(--text)}}
.dashboard{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:24px}}
.dash-card{{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:18px;text-align:center;position:relative;overflow:hidden}}
.dash-card::before{{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:var(--accent)}}
.dash-value{{font-size:28px;font-weight:800}}.dash-label{{font-size:12px;color:var(--text2);margin-top:4px}}
.chart-area,.legend{{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:22px 26px;margin-bottom:24px}}
.chart-area h3{{font-size:15px;margin-bottom:16px}}
.chart-bar-container{{margin-bottom:12px}}.chart-bar-label{{display:flex;justify-content:space-between;font-size:13px;margin-bottom:5px}}
.chart-bar{{height:22px;background:var(--surface2);border-radius:6px;overflow:hidden}}
.chart-bar-fill{{height:100%;border-radius:6px;display:flex;align-items:center;justify-content:flex-end;padding-right:8px;font-size:11px;font-weight:700;color:#fff}}
.module-section{{background:var(--surface);border:1px solid var(--border);border-left:3px solid transparent;border-radius:12px;margin-bottom:16px;overflow:hidden}}
.module-section.open{{border-left-color:var(--accent)}}
.module-header{{padding:16px 22px;cursor:pointer;display:flex;align-items:center;justify-content:space-between}}
.module-header:hover{{background:var(--surface2)}}.module-header-left{{display:flex;align-items:center;gap:14px}}
.module-icon{{width:40px;height:40px;border-radius:10px;display:flex;align-items:center;justify-content:center;font-size:18px}}
.module-title{{font-size:15px;font-weight:700}}.module-count{{font-size:12px;color:var(--text2)}}
.module-header-right{{display:flex;align-items:center;gap:14px}}.module-pct{{font-size:19px;font-weight:800}}
.module-chevron{{color:var(--text2);transition:transform .3s}}.module-section.open .module-chevron{{transform:rotate(180deg)}}
.module-body{{display:none;border-top:1px solid var(--border)}}.module-section.open .module-body{{display:block}}
.check-table{{width:100%;border-collapse:collapse;font-size:13px}}
.check-table th{{background:var(--surface2);padding:10px 12px;text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.6px;color:var(--text2)}}
.check-table td{{padding:10px 12px;border-bottom:1px solid var(--border);vertical-align:top}}
.check-table td.td-item{{font-weight:600;min-width:180px}}.check-table td.td-rec{{color:var(--text2);font-size:12px;max-width:360px}}
.score-badge{{display:inline-block;padding:3px 10px;border-radius:6px;font-weight:700;min-width:32px;text-align:center}}
.score-0{{background:rgba(248,81,73,.15);color:var(--red)}}.score-1{{background:rgba(210,153,34,.15);color:var(--yellow)}}.score-2{{background:rgba(63,185,80,.15);color:var(--green)}}
.legend{{font-size:12px;color:var(--text2)}}
</style></head><body>
<div class="header">
  <div style="font-size:10px;letter-spacing:2.5px;text-transform:uppercase;color:var(--text2);font-weight:600">PALO ALTO NETWORKS · CORTEX XDR</div>
  <h1>Assessment de <span>Madurez</span></h1>
  <p>Generado automáticamente desde la API del tenant · {esc(meta['date'])}</p>
  <div class="gauge"><div class="gauge-num">{a['overall']}%</div><div><div class="gauge-lvl">Nivel: {a['level']}</div><div style="font-size:12px;color:var(--text2)">Madurez global ponderada</div></div></div>
</div>
<div class="meta"><b>Cliente:</b> {esc(meta['customer'])} &nbsp;·&nbsp; <b>Tenant:</b> {esc(meta['tenant'])} &nbsp;·&nbsp; <b>Ingeniero:</b> {esc(meta['engineer'])}<br>
<b>Endpoints:</b> {a['total_endpoints']} ({esc(osrows)}) &nbsp;·&nbsp; <b>Incidentes:</b> {a['incidents']} &nbsp;·&nbsp; <b>Alertas (muestra):</b> {a['alerts_total_sampled']}</div>
<div class="dashboard">{cards}</div>
<div class="chart-area"><h3>Madurez por dimensión</h3>{bars}</div>
{mods}
<div class="legend">Score por check: <b style="color:var(--red)">0</b> = crítico/ausente · <b style="color:var(--yellow)">1</b> = parcial · <b style="color:var(--green)">2</b> = óptimo. Puntajes calculados desde datos reales del tenant vía API pública de Cortex XDR. Nota: la API pública no expone el detalle interno de perfiles de prevención/exclusiones; esas dimensiones se evalúan por su efecto observable (alertas, estado operacional).</div>
</body></html>"""

# ── Main ────────────────────────────────────────────────────────────
if __name__ == "__main__":
    data = collect()
    assessment = build_assessment(data)
    meta = dict(date=datetime.now().strftime("%Y-%m-%d %H:%M"),
                customer=os.environ.get("CLIENTE", "Cliente de prueba"),
                tenant=BASE.replace("https://", ""),
                engineer=os.environ.get("INGENIERO", "David Martínez"))
    outdir = os.path.join(ROOT, "out"); os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "data.json"), "w") as f:
        json.dump({"assessment": assessment}, f, indent=2, default=str)
    with open(os.path.join(outdir, "assessment.html"), "w") as f:
        f.write(render(assessment, meta))
    clear_alert_checkpoint()
    print(f"\n✅ Madurez global: {assessment['overall']}% ({assessment['level']})")
    for d in assessment["dims"]:
        print(f"   {d['icon']} {d['name']}: {d['score']}%")
    print(f"\nArchivos: out/assessment.html  ·  out/data.json")
