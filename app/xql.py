"""XQL para Cortex XDR: helper de consultas + descubrimiento de datasets
(valida qué fuentes de telemetría están realmente ingiriendo)."""
import hashlib, json, secrets, string, time, ssl, urllib.request, urllib.error, os

ROOT = os.path.dirname(os.path.abspath(__file__))

def _env(p):
    d = {}
    for l in open(p):
        l = l.strip()
        if l and "=" in l and not l.startswith("#"):
            k, v = l.split("=", 1); d[k.strip()] = v.strip()
    return d

E = _env(os.environ.get("CORTEX_ENV_FILE", os.path.join(ROOT, ".env")))
KEY, KID, BASE = E["CORTEX_API_KEY"], E["CORTEX_API_KEY_ID"], E["CORTEX_FQDN"].rstrip("/")

def _H():
    n = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(64)); ts = str(int(time.time()) * 1000)
    return {"x-xdr-timestamp": ts, "x-xdr-nonce": n, "x-xdr-auth-id": KID,
            "Authorization": hashlib.sha256((KEY + n + ts).encode()).hexdigest(), "Content-Type": "application/json"}

def _api(path, body):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode(), headers=_H(), method="POST")
    try:
        with urllib.request.urlopen(req, timeout=40, context=ssl.create_default_context()) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:150]

def run_xql(query, tw_from=None, wait=30):
    """Ejecuta una consulta XQL y regresa (status, rows). status: SUCCESS/FAIL/PENDING."""
    body = {"request_data": {"query": query}}
    s, r = _api("/public_api/v1/xql/start_xql_query/", body)
    if s != 200:
        return "FAIL", [], str(r)
    qid = r["reply"]
    waited = 0
    while waited < wait:
        time.sleep(3); waited += 3
        s2, r2 = _api("/public_api/v1/xql/get_query_results/", {"request_data": {"query_id": qid, "pending_flag": True, "limit": 50}})
        if s2 != 200 or not isinstance(r2.get("reply"), dict):
            return "FAIL", [], str(r2)
        st = r2["reply"].get("status")
        if st == "SUCCESS":
            data = r2["reply"].get("results", {}).get("data", [])
            return "SUCCESS", data, ""
        if st in ("FAIL", "FAILED"):
            return "FAIL", [], "query fail"
    return "PENDING", [], "timeout"

# Datasets candidatos por categoría de fuente (nombres comunes de Cortex XDR/XSIAM).
CANDIDATE_DATASETS = {
    "Endpoint (XDR Agent)": ["xdr_data"],
    "NGFW / Red": ["panw_ngfw_traffic_raw", "panw_ngfw_threat_raw", "panw_ngfw_url_raw"],
    "Cloud - AWS": ["amazon_aws_cloudtrail_raw"],
    "Cloud - Azure": ["msft_azure_ad_audit_raw", "msft_azure_activity_raw"],
    "Cloud - GCP": ["google_cloud_audit_logs_raw"],
    "Correo O365": ["msft_o365_general_raw", "msft_o365_exchange_raw"],
    "Identidad": ["saas_security_raw", "okta_sso_raw"],
}

def discover_sources():
    """Regresa {categoria: {'active':bool, 'dataset':str|None}} probando datasets."""
    out = {}
    for cat, datasets in CANDIDATE_DATASETS.items():
        found = None
        for ds in datasets:
            st, rows, _ = run_xql(f"dataset = {ds} | limit 1", wait=20)
            if st == "SUCCESS":
                found = ds; break
        out[cat] = {"active": found is not None, "dataset": found}
    return out

if __name__ == "__main__":
    print("=== Descubrimiento de fuentes vía XQL ===")
    for cat, info in discover_sources().items():
        mark = "✅" if info["active"] else "—"
        print(f"  {mark} {cat}: {info['dataset'] or 'sin datos'}")
