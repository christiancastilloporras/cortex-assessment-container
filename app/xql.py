"""XQL helpers and dataset discovery for Cortex XDR."""
import hashlib
import json
import os
import time

from cortex_api import CortexAPIError, post_json, response_error_detail


ROOT = os.path.dirname(os.path.abspath(__file__))
SOURCE_CACHE = os.path.join(ROOT, "out", "xql_sources.json")
SOURCE_CACHE_TTL = 24 * 60 * 60
SOURCE_CACHE_SCHEMA = 1


def _env(path):
    values = {}
    with open(path, encoding="utf-8") as env_file:
        for line in env_file:
            line = line.strip()
            if line and "=" in line and not line.startswith("#"):
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
    return values


env = _env(os.environ.get("CORTEX_ENV_FILE", os.path.join(ROOT, ".env")))
KEY, KID, BASE = env["CORTEX_API_KEY"], env["CORTEX_API_KEY_ID"], env["CORTEX_FQDN"].rstrip("/")


def _api(path, body, retry_network_errors=True, retry_server_errors=True):
    try:
        return post_json(
            BASE,
            KID,
            KEY,
            path,
            body,
            timeout=40,
            retry_network_errors=retry_network_errors,
            retry_server_errors=retry_server_errors,
        )
    except CortexAPIError as error:
        return 0, str(error)


def _tenant_fingerprint():
    return hashlib.sha256(f"{BASE}\0{KID}".encode()).hexdigest()


def load_source_cache():
    try:
        with open(SOURCE_CACHE, encoding="utf-8") as cache_file:
            cache = json.load(cache_file)
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        print(f"WARNING: Cannot read XQL discovery cache: {error}")
        return None

    created_at = cache.get("created_at") if isinstance(cache, dict) else None
    sources = cache.get("sources") if isinstance(cache, dict) else None
    source_entries_valid = (
        isinstance(sources, dict)
        and set(sources) == set(CANDIDATE_DATASETS)
        and all(
            isinstance(info, dict)
            and info.get("active") in (True, False, None)
            and isinstance(info.get("status"), str)
            and (info.get("dataset") is None or isinstance(info.get("dataset"), str))
            and (info.get("error") is None or isinstance(info.get("error"), str))
            for info in sources.values()
        )
    )
    valid = (
        isinstance(cache, dict)
        and cache.get("schema") == SOURCE_CACHE_SCHEMA
        and cache.get("tenant") == _tenant_fingerprint()
        and isinstance(created_at, (int, float))
        and 0 <= time.time() - created_at < SOURCE_CACHE_TTL
        and source_entries_valid
    )
    if not valid:
        print("WARNING: XQL discovery cache is stale or belongs to another tenant.")
        return None
    return sources


def save_source_cache(sources):
    os.makedirs(os.path.dirname(SOURCE_CACHE), exist_ok=True)
    temporary_path = SOURCE_CACHE + ".tmp"
    cache = {
        "schema": SOURCE_CACHE_SCHEMA,
        "tenant": _tenant_fingerprint(),
        "created_at": time.time(),
        "sources": sources,
    }
    try:
        with open(temporary_path, "w", encoding="utf-8") as cache_file:
            json.dump(cache, cache_file, ensure_ascii=False)
        os.replace(temporary_path, SOURCE_CACHE)
    finally:
        if os.path.exists(temporary_path):
            os.remove(temporary_path)


def load_or_discover_sources(reuse_cache=False):
    if reuse_cache:
        sources = load_source_cache()
        if sources is not None:
            print("XQL: reusing validated source-discovery cache.")
            return sources

    sources = discover_sources()
    save_source_cache(sources)
    return sources


def _query_error_detail(payload):
    reply = payload.get("reply", payload) if isinstance(payload, dict) else payload
    if isinstance(reply, dict):
        details = []
        for key in ("err_code", "err_msg", "err_extra", "error", "message"):
            value = reply.get(key)
            if value:
                details.append(f"{key}={' '.join(str(value).split())[:300]}")
        if details:
            return ": ".join(details)
    return response_error_detail(payload)


def run_xql(query, tw_from=None, wait=30):
    """Execute a query and return (SUCCESS/FAIL/PENDING, rows, error)."""
    body = {"request_data": {"query": query}}
    status, response = _api(
        "/public_api/v1/xql/start_xql_query/",
        body,
        retry_network_errors=False,
        retry_server_errors=False,
    )
    if status != 200:
        if status == 0:
            return "FAIL", [], f"transport failure: {response}"
        return "FAIL", [], f"HTTP {status}: {_query_error_detail(response)}"
    if not isinstance(response, dict) or "reply" not in response:
        return "FAIL", [], "XQL start response had an invalid format."
    query_id = response["reply"]
    waited = 0
    while waited < wait:
        time.sleep(3)
        waited += 3
        result_status, result = _api(
            "/public_api/v1/xql/get_query_results/",
            {
                "request_data": {
                    "query_id": query_id,
                    "pending_flag": True,
                    "limit": 50,
                }
            },
        )
        if result_status != 200:
            if result_status == 0:
                return "FAIL", [], f"transport failure: {result}"
            return "FAIL", [], f"HTTP {result_status}: {_query_error_detail(result)}"
        if not isinstance(result, dict) or not isinstance(result.get("reply"), dict):
            return "FAIL", [], "XQL results response had an invalid format."
        reply = result["reply"]
        query_status = reply.get("status")
        if query_status == "SUCCESS":
            data = reply.get("results", {}).get("data", [])
            return "SUCCESS", data, ""
        if query_status in ("FAIL", "FAILED"):
            return "FAIL", [], _query_error_detail(reply)
    return "PENDING", [], f"query did not complete within {wait}s"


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
    """Probe candidate datasets and distinguish empty results from failed probes."""
    out = {}
    for category, datasets in CANDIDATE_DATASETS.items():
        found = None
        failures = []
        for dataset in datasets:
            print(f"XQL: checking category={category!r}, dataset={dataset!r}.")
            status, rows, error = run_xql(f"dataset = {dataset} | limit 1", wait=20)
            if status == "SUCCESS":
                if rows:
                    found = dataset
                    break
                print(f"XQL: dataset={dataset!r} query succeeded but returned no rows.")
            else:
                failures.append(f"{dataset}: {status} ({error})")
                print(f"XQL: dataset={dataset!r} could not be validated: {status} ({error}).")

        if found is not None:
            out[category] = {
                "active": True,
                "status": "active",
                "dataset": found,
                "error": None,
            }
        elif failures:
            out[category] = {
                "active": None,
                "status": "unverified",
                "dataset": None,
                "error": "; ".join(failures)[:1000],
            }
        else:
            out[category] = {
                "active": False,
                "status": "no_data",
                "dataset": None,
                "error": None,
            }
    return out


if __name__ == "__main__":
    print("=== Descubrimiento de fuentes vía XQL ===")
    for category, info in load_or_discover_sources().items():
        mark = "✅" if info["active"] is True else "?" if info["active"] is None else "—"
        print(f"  {mark} {category}: {info['dataset'] or info['status']}")
