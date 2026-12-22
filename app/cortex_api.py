import gzip
import hashlib
import math
import orjson
import secrets
import ssl
import string
import time
import urllib3
from datetime import timezone
from email.utils import parsedate_to_datetime


MAX_ATTEMPTS = 3
MAX_RETRY_DELAY = 15
HTTP_POOL = urllib3.PoolManager(num_pools=1, maxsize=4, block=True)


class CortexAPIError(RuntimeError):
    pass


def _log(message, logger):
    if logger is None:
        print(message, flush=True)
    else:
        logger(message)


def _headers(api_key_id, api_key):
    nonce = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(64))
    timestamp = str(int(time.time() * 1000))
    authorization = hashlib.sha256(
        (api_key + nonce + timestamp).encode()
    ).hexdigest()
    return {
        "x-xdr-timestamp": timestamp,
        "x-xdr-nonce": nonce,
        "x-xdr-auth-id": api_key_id,
        "Authorization": authorization,
        "Content-Type": "application/json",
        "Accept-Encoding": "gzip",
    }


def _retry_after_seconds(headers):
    value = headers.get("Retry-After") if headers else None
    if not value:
        return None
    try:
        delay = float(value)
    except ValueError:
        try:
            retry_at = parsedate_to_datetime(value)
            if retry_at.tzinfo is None:
                retry_at = retry_at.replace(tzinfo=timezone.utc)
            delay = retry_at.timestamp() - time.time()
        except (TypeError, ValueError, OverflowError):
            return None
    if not math.isfinite(delay):
        return None
    return min(max(delay, 0), MAX_RETRY_DELAY)


def _retry_delay(attempt, headers=None):
    retry_after = _retry_after_seconds(headers)
    if retry_after is not None:
        return retry_after
    return min(2 ** attempt, MAX_RETRY_DELAY)


def _error_detail(error):
    return f"{type(error).__name__}: {error!r}"


def _decode_body(headers, body):
    if headers and headers.get("Content-Encoding", "").lower() == "gzip":
        body = gzip.decompress(body)
    try:
        return orjson.loads(body)
    except orjson.JSONDecodeError:
        return body.decode("utf-8")[:2000]


def response_error_detail(payload):
    if payload in (None, ""):
        return "empty response body"
    if isinstance(payload, dict):
        reply = payload.get("reply", payload)
        if isinstance(reply, dict):
            details = []
            for key in ("err_code", "err_msg", "err_extra"):
                value = reply.get(key)
                if value:
                    text = " ".join(str(value).split())
                    details.append(f"{key}={text[:300]}")
            if details:
                return ": ".join(details)
        return "response did not include documented Cortex error fields"
    if isinstance(payload, str):
        return f"non-JSON response ({len(payload)} characters)"
    return f"unexpected response format ({type(payload).__name__})"


def post_json(
    base,
    api_key_id,
    api_key,
    path,
    body,
    timeout=60,
    retry_network_errors=True,
    retry_server_errors=True,
    logger=None,
):
    url = base.rstrip("/") + "/" + path.lstrip("/")
    for attempt in range(MAX_ATTEMPTS):
        retry_error = None
        retry_headers = None
        response = None
        request_body = orjson.dumps(body)
        request_headers = _headers(api_key_id, api_key)
        started = time.monotonic()
        _log(
            f"Cortex API: POST {path} (attempt {attempt + 1}/{MAX_ATTEMPTS}, "
            f"timeout={timeout}s).",
            logger,
        )
        try:
            response = HTTP_POOL.request(
                "POST",
                url,
                body=request_body,
                headers=request_headers,
                timeout=timeout,
                retries=False,
                redirect=False,
                preload_content=False,
            )
            body_bytes = response.read(decode_content=False)
            payload = _decode_body(response.headers, body_bytes)
            status = response.status
            _log(
                f"Cortex API: POST {path} returned HTTP {status} "
                f"in {time.monotonic() - started:.2f}s "
                f"({len(body_bytes)} response bytes).",
                logger,
            )
            if status != 200:
                _log(
                    f"Cortex API: POST {path} error detail: "
                    f"{response_error_detail(payload)}.",
                    logger,
                )
            retryable = status == 429 or (
                retry_server_errors and (status == 408 or 500 <= status < 600)
            )
            if not retryable or attempt + 1 == MAX_ATTEMPTS:
                return status, payload
            reason = getattr(response, "reason", "")
            detail = f"HTTP {status} {reason}".strip()
            retry_error = RuntimeError(detail)
            retry_headers = response.headers
        except (urllib3.exceptions.SSLError, ssl.SSLError) as error:
            raise CortexAPIError(
                f"Cortex API request to {path} failed after {attempt + 1} "
                f"attempt(s): {_error_detail(error)}"
            ) from error
        except (urllib3.exceptions.HTTPError, OSError, EOFError) as error:
            if not retry_network_errors:
                raise CortexAPIError(
                    f"Cortex API request to {path} failed after {attempt + 1} "
                    f"attempt(s): {_error_detail(error)}"
                ) from error
            detail = _error_detail(error)
            retry_error = error
        finally:
            if response is not None:
                response.release_conn()

        if attempt + 1 == MAX_ATTEMPTS:
            raise CortexAPIError(
                f"Cortex API request to {path} failed after {MAX_ATTEMPTS} "
                f"attempt(s): {detail}"
            ) from retry_error
        delay = _retry_delay(attempt, retry_headers)
        _log(
            f"Retrying Cortex API request to {path} after {detail} "
            f"(attempt {attempt + 2}/{MAX_ATTEMPTS}, wait {delay:g}s).",
            logger,
        )
        time.sleep(delay)
