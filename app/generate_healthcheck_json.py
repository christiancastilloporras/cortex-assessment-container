"""
Genera un JSON en el formato de la plantilla "Cortex XDR - Healthcheck Interactivo
v2.0", auto-llenando con datos reales de la API los checks que se pueden
determinar (score + comentario), para cargarlo con "Cargar JSON" en la plantilla.

El catálogo (9 módulos, 81 checks y sus pesos) se PARSEA de la propia plantilla
para que el state tenga la estructura exacta que espera el HTML.
"""
import json, os, re, datetime, time
from cortex_assessment import (
    days_since,
    latest_versions,
    load_or_collect_raw_data,
    pct,
    requested_collection_cap,
    vtuple,
    OS_MAP,
)

ROOT = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.environ.get(
    "HEALTHCHECK_TEMPLATE",
    os.path.join(ROOT, "healthcheck_template.html"),
)

def parse_catalog(path):
    """Extrae [(module_name, [(item_name, peso_i), ...]), ...] del HTML."""
    txt = open(path, encoding="utf-8").read()
    start = txt.index("const MODULES = [")
    end = txt.index("\n];", start)
    blk = txt[start:end]
    # eventos en orden: encabezado de módulo (name:) o item (item:+peso_i)
    pat = re.compile(r'name:\s*"([^"]+)"|item:\s*"((?:[^"\\]|\\.)*)"[\s\S]*?peso_i:\s*(\d)')
    modules, cur = [], None
    for m in pat.finditer(blk):
        if m.group(1) is not None:            # nuevo módulo
            cur = {"name": m.group(1), "items": []}
            modules.append(cur)
        elif cur is not None:                 # item
            name = m.group(2).replace('\\"', '"').replace("\\\\", "\\")
            cur["items"].append((name, int(m.group(3))))
    return modules

def metrics(d):
    eps = d["endpoints"]; total = len(eps) or 1
    latest = latest_versions(d["versions"])
    connected = sum(1 for e in eps if e.get("endpoint_status") == "CONNECTED")
    protected = sum(1 for e in eps if e.get("operational_status") == "PROTECTED")
    notprot = total - protected
    scan_ok = sum(1 for e in eps if e.get("scan_status") == "SCAN_STATUS_SUCCESS")
    up = 0
    for e in eps:
        lv = latest.get(OS_MAP.get(e.get("os_type"), ""))
        if lv and vtuple(e.get("endpoint_version")) >= vtuple(lv):
            up += 1
    content_fresh = sum(1 for e in eps if (days_since(e.get("last_content_update_time")) or 999) <= 7)
    inc = d["incidents"]; ninc = len(inc) or 1
    res = lambda i: str(i.get("status", "")).startswith("resolved")
    inc_res = sum(1 for i in inc if res(i))
    open_high = sum(1 for i in inc if not res(i) and i.get("severity") in ("high", "critical"))
    mt = [(i["resolved_timestamp"] - i["creation_time"]) / 3600000 for i in inc
          if res(i) and i.get("resolved_timestamp") and i.get("creation_time")]
    mttr = round(sorted(mt)[len(mt)//2], 1) if mt else None
    al = d["alerts"]; nal = len(al) or 1
    prevented = sum(1 for a in al if any(w in (a.get("action_pretty") or a.get("action") or "").lower() for w in ("prevent", "block")))
    crit = sum(1 for a in al if a.get("severity") == "critical")

    # Estado por módulo (operational_status_details): endpoints sin fallo de módulo real
    def mod_bad(e):
        out = []
        for x in (e.get("operational_status_details") or []):
            title = (x.get("title", "") if isinstance(x, dict) else str(x)).lower()
            if "widget" in title:
                continue
            if any(k in title for k in ("btp", "antimalware", "malware", "exploit", "protection", "exception")):
                out.append(title)
        return out
    module_ok = sum(1 for e in eps if not mod_bad(e))

    # Presencia de analítica / identidad por fuente-categoría de alertas
    def blob(a):
        return (str(a.get("source", "")) + " " + str(a.get("category", ""))).lower()
    analytics_present = any(("analytics" in blob(a) or "bioc" in blob(a) or "behavior" in blob(a)) for a in al)
    identity_present = any(("identity" in blob(a) or "ciem" in blob(a) or "itdr" in blob(a)) for a in al)

    return dict(total=len(eps), connected=connected, protected=protected, notprot=notprot,
                scan_ok=scan_ok, up=up, content_fresh=content_fresh, latest=latest,
                ninc=len(inc), inc_res=inc_res, open_high=open_high, mttr=mttr,
                nal=len(al), prevented=prevented, crit=crit, module_ok=module_ok,
                analytics_present=analytics_present, identity_present=identity_present,
                scripts=(d["scripts"].get("total_count", 0) if isinstance(d["scripts"], dict) else 0),
                sources={}, rbac_users=None, rbac_roles=None)

def thr(v, g, y, higher=True):
    if v is None: return 0
    return (2 if v >= g else 1 if v >= y else 0) if higher else (2 if v <= g else 1 if v <= y else 0)

def autofill(module, item, M):
    """Devuelve (score, comment) o None si el check no es auto-determinable."""
    t = M["total"]
    src = M.get("sources", {})

    if module == "Salud de Agentes":
        if "Estado de Protección" in item:
            p = pct(M["protected"], t)
            return thr(p, 100, 80), f"[API] {M['protected']}/{t} PROTECTED ({p}%). {M['notprot']} no protegidos."
        if "Content Status" in item:
            p = pct(M["content_fresh"], t)
            return thr(p, 95, 80), f"[API] {M['content_fresh']}/{t} con content ≤7 días ({p}%)."
        if "EOL" in item:
            p = pct(M["up"], t)
            return thr(p, 90, 70), f"[API] {M['up']}/{t} en versión de agente actual ({p}%). Últimas: {M['latest']}."
        if "EDR activo" in item:
            p = pct(M["connected"], t)
            return thr(p, 95, 80), f"[API] {M['connected']}/{t} agentes conectados/activos ({p}%)."

    if module == "Gestión de Incidentes" and "Cases Status Board" in item:
        p = pct(M["inc_res"], M["ninc"])
        return thr(p, 70, 30), f"[API] {M['inc_res']}/{M['ninc']} incidentes resueltos ({p}%). {M['open_high']} high/critical abiertos. MTTR mediano: {M['mttr']} h."

    if module == "Perfiles de Seguridad":
        if "Exploit Settings" in item or "Malware Settings" in item:
            p = pct(M["prevented"], M["nal"])
            return (2 if p >= 50 else 1 if p >= 20 else 0), f"[API] {p}% de las alertas ({M['prevented']}/{M['nal']}) en modo bloqueo/prevención. Revisar perfiles en modo solo-alerta."
        if "Agent Security" in item:
            p = pct(M["module_ok"], t)
            return thr(p, 95, 80), f"[API] {M['module_ok']}/{t} endpoints sin fallo de módulo de seguridad ({p}%) según operational_status_details."

    if module == "Hardening Server" and item == "Licenses":
        return 1, f"[API] {t} endpoints activos en el tenant. Validar excesos/subutilización de licencias."

    if module == "Integraciones":
        def ds(cat, label):
            active = src.get(cat, False)
            if active is None:
                return None
            return (2 if active else 0), f"[API/XQL] {label}: {'ingesta detectada ✅' if active else 'sin telemetría detectada'}."
        if item == "NGFWs" or ("NGFW" in item and "IOT" not in item):
            return ds("NGFW / Red", "NGFW Palo Alto")
        if "Office 365" in item or "Microsoft 365 Email" in item:
            return ds("Correo O365", "Office 365 / correo")
        if "Azure" in item:
            return ds("Cloud - Azure", "Azure")
        if "Google Cloud" in item or "Google Workspace" in item:
            return ds("Cloud - GCP", "Google Cloud")
        if "Amazon S3" in item or "Cloudtrail" in item:
            return ds("Cloud - AWS", "AWS CloudTrail")

    if module == "Capacidades de Analítica":
        if "Analytics Engine" in item:
            return (2 if M["analytics_present"] else 0), f"[API] Alertas de analítica/BIOC {'detectadas ✅ (motor activo)' if M['analytics_present'] else 'NO detectadas (¿motor apagado?)'}."
        if "Identity Analytics" in item:
            return (2 if M["identity_present"] else 0), f"[API] Alertas de identidad {'detectadas ✅' if M['identity_present'] else 'NO detectadas'}."

    if module == "Usuarios & Roles":
        if "User Access" in item and M.get("rbac_users") is not None:
            return 1, f"[API] {M['rbac_users']} usuarios con acceso; {M.get('rbac_stale')} sin login >90 días. Validar con el cliente quiénes deben tener acceso y depurar inactivos."
        if "Custom Roles" in item and M.get("rbac_roles") is not None:
            return 1, f"[API] {M['rbac_roles']} roles distintos en uso. Validar principio de mínimo privilegio."
        if "SSO" in item and M.get("rbac_sso") is not None:
            n = M["rbac_sso"]
            return (2 if n > 0 else 0), f"[API] {n}/{M['rbac_users']} usuarios vía SSO/SAML. {'SSO en uso ✅' if n > 0 else 'Sin SSO detectado — integrar el IdP del cliente.'}"

    return None


def _source_validation_comment(module, item, metrics_data):
    if module != "Integraciones":
        return None
    category = None
    if item == "NGFWs" or ("NGFW" in item and "IOT" not in item):
        category = "NGFW / Red"
    elif "Office 365" in item or "Microsoft 365 Email" in item:
        category = "Correo O365"
    elif "Azure" in item:
        category = "Cloud - Azure"
    elif "Google Cloud" in item or "Google Workspace" in item:
        category = "Cloud - GCP"
    elif "Amazon S3" in item or "Cloudtrail" in item:
        category = "Cloud - AWS"
    info = metrics_data.get("source_details", {}).get(category, {})
    if info.get("active") is None:
        return (
            "⚠ XQL no pudo validar esta fuente; no se debe interpretar como "
            f"ausencia de telemetría. Detalle: {info.get('error') or info.get('status')}."
        )
    return None


def main():
    cat = parse_catalog(TEMPLATE)
    print("Catálogo:", sum(len(m['items']) for m in cat), "checks en", len(cat), "módulos")
    cap = requested_collection_cap()
    data, _, _ = load_or_collect_raw_data(
        cap,
        use_cache=os.environ.get("USE_CACHE") == "1",
    )
    M = metrics(data)

    import xql
    print("Descubriendo fuentes vía XQL…")
    M["source_details"] = xql.load_or_discover_sources(
        reuse_cache=os.environ.get("USE_CACHE") == "1"
    )
    M["sources"] = {
        category: info.get("active")
        for category, info in M["source_details"].items()
    }

    # Usuarios & Roles (solo si la key tiene permiso RBAC; si no, 403 → se salta)
    try:
        from cortex_assessment import api as cxapi
    except Exception:
        cxapi = None
    M["rbac_stale"] = M["rbac_sso"] = None
    if cxapi:
        try:
            rep = cxapi("/public_api/v1/rbac/get_users/", {"request_data": {}})
            users = rep if isinstance(rep, list) else (rep.get("reply") or rep.get("data") or [] if isinstance(rep, dict) else [])
            if isinstance(users, list) and users:
                now_ms = time.time() * 1000
                def _stale(u):
                    ll = u.get("last_logged_in")
                    return (not ll) or (isinstance(ll, (int, float)) and (now_ms - ll) / 86400000 > 90)
                M["rbac_users"] = len(users)
                M["rbac_roles"] = len({u.get("role_name") for u in users if u.get("role_name")})
                M["rbac_stale"] = sum(1 for u in users if _stale(u))
                M["rbac_sso"] = sum(1 for u in users if any(k in str(u.get("user_type", "")).lower() for k in ("saml", "sso", "saml2")))
        except Exception:
            pass

    state, filled = [], 0
    for mod in cat:
        row = []
        for (item_name, peso) in mod["items"]:
            af = autofill(mod["name"], item_name, M)
            if af:
                row.append({"req": 1, "peso_i": peso, "score": af[0], "comment": af[1]})
                filled += 1
            else:
                row.append({"req": 1, "peso_i": peso, "score": 0,
                            "comment": _source_validation_comment(mod["name"], item_name, M)
                            or "⚠ Revisar en consola — no visible por API pública"})
        state.append(row)

    out = {
        "version": "2.0",
        "date": datetime.date.today().isoformat(),
        "customer": os.environ.get("CLIENTE", "Cliente de prueba (LATAM DCS)"),
        "engineer": os.environ.get("INGENIERO", "David Martínez"),
        "license": "",
        "endpoints": str(M["total"]),
        "tenant": "xdr-latam-dcs",
        "state": state,
    }
    os.makedirs(os.path.join(ROOT, "out"), exist_ok=True)
    path = os.path.join(ROOT, "out", "healthcheck_autofilled.json")
    json.dump(out, open(path, "w"), ensure_ascii=False, indent=2)
    print(f"\n✅ {filled} checks auto-llenados desde la API.")
    print(f"Archivo: {path}")
    print("→ Ábrelo con 'Cargar JSON' en tu plantilla Healthcheck v2.0.")

if __name__ == "__main__":
    main()
