import gzip
import hashlib
import http.client
import json
import math
import secrets
import ssl
import string
import time
import urllib.error
import urllib.request
from datetime import timezone
from email.utils import parsedate_to_datetime


MAX_ATTEMPTS = 3
MAX_RETRY_DELAY = 15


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


def _retry_after_seconds(error):
    value = error.headers.get("Retry-After") if error.headers else None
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


def _retry_delay(attempt, error):
    if isinstance(error, urllib.error.HTTPError):
        retry_after = _retry_after_seconds(error)
        if retry_after is not None:
            return retry_after
    return min(2 ** attempt, MAX_RETRY_DELAY)


def _error_detail(error):
    if isinstance(error, urllib.error.HTTPError):
        return f"HTTP {error.code} {error.reason}"
    if isinstance(error, urllib.error.URLError):
        reason = error.reason
        return f"{type(error).__name__} (reason: {type(reason).__name__}: {reason!r})"
    return f"{type(error).__name__}: {error!r}"


def _decode_body(headers, body):
    if headers and headers.get("Content-Encoding", "").lower() == "gzip":
        body = gzip.decompress(body)
    text = body.decode("utf-8")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text[:2000]


def response_error_detail(payload):
    if payload in (None, ""):
        return "empty response body"
    if isinstance(payload, dict):
        reply = payload.get("reply", payload)
        if isinstance(reply, dict):
            details = [
                str(reply[key])
                for key in ("err_code", "err_msg", "err_extra")
                if reply.get(key)
            ]
            if details:
                return ": ".join(details)
    if isinstance(payload, str):
        return payload
    return json.dumps(payload, ensure_ascii=False)[:500]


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
        request = urllib.request.Request(
            url,
            data=json.dumps(body).encode(),
            headers=_headers(api_key_id, api_key),
            method="POST",
        )
        started = time.monotonic()
        _log(
            f"Cortex API: POST {path} (attempt {attempt + 1}/{MAX_ATTEMPTS}, "
            f"timeout={timeout}s).",
            logger,
        )
        try:
            with urllib.request.urlopen(
                request,
                timeout=timeout,
                context=ssl.create_default_context(),
            ) as response:
                body_bytes = response.read()
                payload = _decode_body(response.headers, body_bytes)
                _log(
                    f"Cortex API: POST {path} returned HTTP {response.status} "
                    f"in {time.monotonic() - started:.2f}s "
                    f"({len(body_bytes)} response bytes).",
                    logger,
                )
                return response.status, payload
        except urllib.error.HTTPError as error:
            try:
                body_bytes = error.read()
                payload = _decode_body(error.headers, body_bytes)
            finally:
                error.close()
            _log(
                f"Cortex API: POST {path} returned HTTP {error.code} "
                f"in {time.monotonic() - started:.2f}s "
                f"({len(body_bytes)} response bytes).",
                logger,
            )
            retryable = error.code == 429 or (
                retry_server_errors and (error.code == 408 or 500 <= error.code < 600)
            )
            if not retryable or attempt + 1 == MAX_ATTEMPTS:
                return error.code, payload
            detail = f"HTTP {error.code} {error.reason}"
            retry_error = error
        except urllib.error.URLError as error:
            if isinstance(error.reason, ssl.SSLError) or not retry_network_errors:
                raise CortexAPIError(
                    f"Cortex API request to {path} failed after {attempt + 1} "
                    f"attempt(s): {_error_detail(error)}"
                ) from error
            detail = _error_detail(error)
            retry_error = error
        except ssl.SSLError as error:
            raise CortexAPIError(
                f"Cortex API request to {path} failed after {attempt + 1} "
                f"attempt(s): {_error_detail(error)}"
            ) from error
        except (
            TimeoutError,
            ConnectionError,
            OSError,
            EOFError,
            http.client.HTTPException,
        ) as error:
            if not retry_network_errors:
                raise CortexAPIError(
                    f"Cortex API request to {path} failed after {attempt + 1} "
                    f"attempt(s): {_error_detail(error)}"
                ) from error
            detail = _error_detail(error)
            retry_error = error

        if attempt + 1 == MAX_ATTEMPTS:
            raise CortexAPIError(
                f"Cortex API request to {path} failed after {MAX_ATTEMPTS} "
                f"attempt(s): {detail}"
            ) from retry_error
        delay = _retry_delay(attempt, retry_error) if isinstance(
            retry_error, urllib.error.HTTPError
        ) else min(2 ** attempt, MAX_RETRY_DELAY)
        _log(
            f"Retrying Cortex API request to {path} after {detail} "
            f"(attempt {attempt + 2}/{MAX_ATTEMPTS}, wait {delay:g}s).",
            logger,
        )
        time.sleep(delay)
