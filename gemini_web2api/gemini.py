"""Gemini StreamGenerate protocol implementation with httpx streaming and cookie rotation."""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import random
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from . import networking  # noqa: F401 - applies IPv4-first DNS preference on import

try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    HAS_HTTPX = False

from .config import CONFIG

COOKIE_1PSID = "__Secure-1PSID"
COOKIE_1PSIDTS = "__Secure-1PSIDTS"
COOKIE_3PSIDTS = "__Secure-3PSIDTS"
COOKIE_1PSIDCC = "__Secure-1PSIDCC"
COOKIE_3PSIDCC = "__Secure-3PSIDCC"
COOKIE_1PSIDRTS = "__Secure-1PSIDRTS"
COOKIE_3PSIDRTS = "__Secure-3PSIDRTS"

ENDPOINT_ROTATE_COOKIES = "https://accounts.google.com/RotateCookies"
ROTATE_COOKIES_DATA = '[000,"-0000000000000000000"]'
THROTTLE_ERROR_CODES = {"1095"}
_BARD_ERROR_RE = re.compile(r'BardErrorInfo["\'\s,:]*\[(\d+)\]')


class GeminiThrottleError(RuntimeError):
    """Raised when Gemini upstream throttles the request (e.g. BardErrorInfo [1095])."""

DEFAULT_PUSH_ID = "feeds/mcudyrk2a4khkz"
DEFAULT_PCTX = "CgcSBWjK7pYx"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
)

_CODE_EXEC_RE = re.compile(
    r"```(?:python|javascript|text)\?code_(?:reference|stdout)&code_event_index=\d+\n.*?```\n?",
    re.DOTALL,
)
_CARD_URL_RE = re.compile(
    r"(?:!?\[[^\]]*\]\(https?://(?:[a-zA-Z0-9_-]+\.)?googleusercontent\.com/"
    r"(?:card_content|generated_image|image_generation)[^\)]*\)"
    r"|\[?https?://(?:[a-zA-Z0-9_-]+\.)?googleusercontent\.com/"
    r"(?:card_content|generated_image|image_generation)[^\]\s]*\]?)\n?"
)
_UNCLOSED_CODE_EXEC_RE = re.compile(
    r"```(?:python|javascript|text)\?code_(?:reference|stdout)&code_event_index=\d+\n(?:(?!```).)*$",
    re.DOTALL,
)
_UNCLOSED_CARD_URL_RE = re.compile(
    r"(?:!?\[[^\]]*\]\()?https?://(?:[a-zA-Z0-9_-]+\.)?googleusercontent\.com/"
    r"(?:card_content|generated_image|image_generation)[^\s\)]*$"
)
_BARD_ERR_RE = _BARD_ERROR_RE
_SNLM0E_RE = re.compile(r'"SNlM0e"\s*:\s*"([^"]+)"')
_CFB2H_RE = re.compile(r'"cfb2h"\s*:\s*"([^"]+)"')
_PUSH_ID_RE = re.compile(r'"qKIAYe"\s*:\s*"([^"]+)"')
_PCTX_RE = re.compile(r'"Ylro7b"\s*:\s*"([^"]+)"')
_AT_RE = re.compile(r'"thykhd"\s*:\s*"([^"]+)"')

_ORIGIN_BOUND_COOKIES = frozenset({"LSID", "__Host-1PLSID", "__Host-3PLSID"})

_ssl_ctx = None
_cookie_cache = {
    "str": "",
    "sapisid": None,
    "mtime": 0,
    "base_1psid": None,
    "base_3psid": None,
    "last_rotated": 0.0,
}
_httpx_client = None
_httpx_client_cfg = None
_cookie_lock = threading.RLock()
_rotation_lock = threading.Lock()
_refresh_lock = threading.Lock()
_client_lock = threading.Lock()
_log_lock = threading.Lock()
_last_rotation_time = 0.0
_last_refresh_time = 0.0
_global_rotator = None


def log(msg: str):
    if CONFIG["log_requests"]:
        with _log_lock:
            sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] {msg}\n")
            sys.stderr.flush()


def _get_ssl_ctx():
    global _ssl_ctx
    if _ssl_ctx is None:
        _ssl_ctx = ssl.create_default_context()
    return _ssl_ctx


def _get_httpx_client():
    global _httpx_client, _httpx_client_cfg
    if not HAS_HTTPX:
        return None
    proxy = CONFIG.get("proxy")
    timeout = CONFIG["request_timeout_sec"]
    cfg_key = (proxy, timeout)
    if _httpx_client is None or _httpx_client_cfg != cfg_key:
        with _client_lock:
            if _httpx_client is None or _httpx_client_cfg != cfg_key:
                transport = httpx.HTTPTransport(proxy=proxy) if proxy else None
                _httpx_client = httpx.Client(transport=transport, timeout=timeout, verify=True)
                _httpx_client_cfg = cfg_key
    return _httpx_client


def urlopen_with_proxy(req: urllib.request.Request, timeout: float):
    """Open a urllib request using the configured SSL context and optional proxy."""
    ctx = _get_ssl_ctx()
    proxy = CONFIG.get("proxy")
    if proxy:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
            urllib.request.HTTPSHandler(context=ctx),
        )
        return opener.open(req, timeout=timeout)
    return urllib.request.urlopen(req, context=ctx, timeout=timeout)


def decompress_response(raw_content: bytes, content_encoding: str | None) -> str:
    """Decode an HTTP response body, decompressing gzip if needed."""
    if content_encoding and content_encoding.lower() == "gzip":
        try:
            raw_content = gzip.decompress(raw_content)
        except Exception:
            pass
    return raw_content.decode("utf-8", errors="replace")


def _resolve_cookie_path(update_config: bool = False) -> str | None:
    """Resolve configured cookie_file path, checking repo root for relative paths."""
    cookie_file = CONFIG.get("cookie_file")
    if not cookie_file:
        return None
    if not os.path.isabs(cookie_file) and not os.path.exists(cookie_file):
        alt = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), cookie_file)
        if os.path.exists(alt):
            if update_config:
                CONFIG["cookie_file"] = alt
            return alt
    return cookie_file


def _atomic_write_text(path: str, content: str) -> None:
    """Atomically write UTF-8 text to path using a thread-unique temp file."""
    parent_dir = os.path.dirname(os.path.abspath(path))
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:6]}"
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(content)
        os.replace(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def update_cookie_metadata(updates: dict) -> bool:
    """Safely merge metadata fields into a JSON cookie file and refresh cache mtime."""
    if not updates:
        return False
    with _cookie_lock:
        cookie_file = _resolve_cookie_path()
        if not cookie_file or not os.path.exists(cookie_file):
            return False
        try:
            with open(cookie_file, "r", encoding="utf-8") as f:
                cdata = json.load(f)
            if not isinstance(cdata, dict):
                return False
            cdata.update(updates)
            _atomic_write_text(cookie_file, json.dumps(cdata, indent=2, ensure_ascii=False) + "\n")
            _cookie_cache["mtime"] = os.path.getmtime(cookie_file)
            return True
        except Exception as e:
            log(f"Failed to update cookie metadata in {cookie_file}: {e}")
            return False


def parse_cookie_string(cookie_str: str) -> dict:
    """Parse cookie header string into a dictionary of {name: value}."""
    cookies = {}
    if not cookie_str:
        return cookies
    for part in cookie_str.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            k_clean = k.strip()
            if k_clean:
                cookies[k_clean] = v.strip()
    return cookies


def format_cookie_string(cookies: dict) -> str:
    """Format cookie dictionary back into a Cookie header string."""
    return "; ".join(f"{k}={v}" for k, v in cookies.items() if k and v is not None)


def extract_cookie_value(cookie_str: str, name: str) -> str | None:
    """Extract a single cookie value from a cookie string."""
    return parse_cookie_string(cookie_str).get(name)


def parse_set_cookie_headers(set_cookie_headers: list) -> dict:
    """Extract cookie key-value pairs from a list of Set-Cookie header strings."""
    result = {}
    for header in set_cookie_headers:
        if not header:
            continue
        first_part = header.split(";", 1)[0].strip()
        if "=" in first_part:
            k, v = first_part.split("=", 1)
            k_clean = k.strip()
            if k_clean:
                result[k_clean] = v.strip()
    return result


def sanitize_cookie(cookie_str: str) -> str:
    """Filter out accounts.google.com-only LSID cookies while preserving Gemini session cookies."""
    filtered = []
    for pair in cookie_str.split(";"):
        if "=" not in pair:
            continue
        name, val = pair.split("=", 1)
        name_clean = name.strip()
        if name_clean in _ORIGIN_BOUND_COOKIES:
            continue
        filtered.append(f"{name_clean}={val.strip()}")
    return "; ".join(filtered)


def save_cookie_file(cookie_str: str, extra_data: dict = None) -> bool:
    """Persist cookie string to file (JSON or raw text) and update memory cache."""
    cookie_str = sanitize_cookie(cookie_str)
    cookies = parse_cookie_string(cookie_str)
    sapisid = cookies.get("SAPISID")
    now = time.time()

    with _cookie_lock:
        _cookie_cache["str"] = cookie_str
        if sapisid:
            _cookie_cache["sapisid"] = sapisid
        if cookies.get(COOKIE_1PSID) and not _cookie_cache.get("base_1psid"):
            _cookie_cache["base_1psid"] = cookies[COOKIE_1PSID]
        if cookies.get("__Secure-3PSID") and not _cookie_cache.get("base_3psid"):
            _cookie_cache["base_3psid"] = cookies["__Secure-3PSID"]
        _cookie_cache["last_rotated"] = now

        resolved_path = _resolve_cookie_path()
        if not resolved_path:
            return True

        try:
            is_json = False
            data = {}
            if os.path.exists(resolved_path):
                with open(resolved_path, "r", encoding="utf-8") as f:
                    content = f.read().strip()
                if content.startswith("{"):
                    try:
                        parsed = json.loads(content)
                        if isinstance(parsed, dict):
                            data = parsed
                            is_json = True
                    except Exception:
                        is_json = False
            elif resolved_path.endswith(".json"):
                is_json = True

            if is_json:
                data["cookie"] = cookie_str
                data["last_rotated"] = int(now)
                if sapisid:
                    data["sapisid"] = sapisid
                if extra_data:
                    data.update(extra_data)
                _atomic_write_text(resolved_path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")
            else:
                _atomic_write_text(resolved_path, cookie_str)

            _cookie_cache["mtime"] = os.path.getmtime(resolved_path)
            return True
        except Exception as e:
            log(f"Failed to save cookie file to {resolved_path}: {e}")
            return False


def rotate_1psidts(force: bool = False) -> str | None:
    """Refresh the __Secure-1PSIDTS cookie via Google's RotateCookies endpoint.

    Pins and preserves the original base __Secure-1PSID and __Secure-3PSID, updates
    __Secure-1PSIDTS and related cookies, and saves refreshed cookies back to file and cache.
    """
    global _last_rotation_time
    with _rotation_lock:
        cookie_str, _ = load_cookie()
        if not cookie_str:
            return None

        cookies = parse_cookie_string(cookie_str)
        with _cookie_lock:
            base_psid = _cookie_cache.get("base_1psid") or cookies.get(COOKIE_1PSID)
            base_3psid = _cookie_cache.get("base_3psid") or cookies.get("__Secure-3PSID")
            if not base_psid:
                log("Cookie rotation skipped: __Secure-1PSID not found.")
                return None
            _cookie_cache["base_1psid"] = base_psid
            if base_3psid:
                _cookie_cache["base_3psid"] = base_3psid
            effective_last_rot = max(_last_rotation_time, _cookie_cache.get("last_rotated", 0.0))

        now = time.time()
        if not force and effective_last_rot and (now - effective_last_rot < 60):
            log("Cookie rotation skipped: last rotated < 60s ago.")
            return cookies.get(COOKIE_1PSIDTS)
        if not force and cookies.get(COOKIE_1PSIDTS) and not is_cookie_expiring():
            log("Cookie rotation skipped: cookies are valid and not expiring.")
            return cookies.get(COOKIE_1PSIDTS)

        req_headers = {
            "Content-Type": "application/json",
            "Origin": "https://accounts.google.com",
            "User-Agent": USER_AGENT,
            "Cookie": cookie_str,
        }
        proxy = CONFIG.get("proxy")
        timeout = min(CONFIG.get("request_timeout_sec", 30), 30)

        set_cookie_headers = []
        resp_cookies = None
        try:
            if HAS_HTTPX:
                transport = httpx.HTTPTransport(proxy=proxy) if proxy else None
                with httpx.Client(transport=transport, timeout=timeout, verify=True) as client:
                    resp = client.post(ENDPOINT_ROTATE_COOKIES, headers=req_headers, content=ROTATE_COOKIES_DATA)
                    if resp.status_code == 401:
                        log("RotateCookies 401 Unauthorized: __Secure-1PSID is invalid or expired.")
                        return None
                    resp.raise_for_status()
                    set_cookie_headers = resp.headers.get_list("set-cookie")
                    resp_cookies = resp.cookies
            else:
                req = urllib.request.Request(
                    ENDPOINT_ROTATE_COOKIES,
                    data=ROTATE_COOKIES_DATA.encode("utf-8"),
                    headers=req_headers,
                    method="POST",
                )
                resp = urlopen_with_proxy(req, timeout=timeout)
                try:
                    set_cookie_headers = resp.headers.get_all("Set-Cookie") or []
                finally:
                    resp.close()
        except urllib.error.HTTPError as e:
            try:
                if e.code == 401:
                    log("RotateCookies 401 Unauthorized: __Secure-1PSID is invalid or expired.")
                else:
                    log(f"RotateCookies HTTP error: {e}")
            finally:
                e.close()
            return None
        except Exception as e:
            log(f"RotateCookies request failed: {e}")
            return None

        new_cookies = parse_set_cookie_headers(set_cookie_headers)
        if resp_cookies and not new_cookies.get(COOKIE_1PSIDTS):
            for name, val in resp_cookies.items():
                if name not in new_cookies:
                    new_cookies[name] = val

        new_1psidts = new_cookies.get(COOKIE_1PSIDTS)
        if not new_1psidts:
            log(f"RotateCookies completed but __Secure-1PSIDTS not found in response cookies: {list(new_cookies.keys())}")
            return None

        for k, v in new_cookies.items():
            if k not in (COOKIE_1PSID, "__Secure-3PSID"):
                cookies[k] = v

        # Strictly preserve the base __Secure-1PSID and __Secure-3PSID
        cookies[COOKIE_1PSID] = base_psid
        if base_3psid:
            cookies["__Secure-3PSID"] = base_3psid

        # Keep recovery tokens in sync if present
        if COOKIE_1PSIDRTS in cookies:
            cookies[COOKIE_1PSIDRTS] = new_1psidts
        new_3psidts = new_cookies.get(COOKIE_3PSIDTS)
        if new_3psidts and COOKIE_3PSIDRTS in cookies:
            cookies[COOKIE_3PSIDRTS] = new_3psidts

        updated_cookie_str = format_cookie_string(cookies)
        _last_rotation_time = now
        save_cookie_file(updated_cookie_str)
        log(f"Successfully rotated __Secure-1PSIDTS: {new_1psidts[:12]}...")
        return new_1psidts


def is_cookie_expiring(max_age_sec: float = None) -> bool:
    """Check if current cookies are expiring or missing __Secure-1PSIDTS."""
    if max_age_sec is None:
        cfg = CONFIG.get("cookie_rotate_interval_sec")
        if isinstance(cfg, (list, tuple)) and len(cfg) >= 1:
            max_age_sec = float(cfg[0])
        elif cfg is not None:
            max_age_sec = float(cfg)
        else:
            max_age_sec = 3600.0

    cookie_str, _ = load_cookie()
    if not cookie_str:
        return False

    cookies = parse_cookie_string(cookie_str)
    if COOKIE_1PSID not in cookies:
        return False

    if COOKIE_1PSIDTS not in cookies:
        return True

    with _cookie_lock:
        last_rot = max(_cookie_cache.get("last_rotated", 0.0), _last_rotation_time)
        if not last_rot:
            cookie_file = _resolve_cookie_path()
            if cookie_file and os.path.exists(cookie_file):
                try:
                    with open(cookie_file, "r", encoding="utf-8") as f:
                        cdata = json.load(f)
                    if isinstance(cdata, dict) and "last_rotated" in cdata:
                        last_rot = float(cdata["last_rotated"])
                except Exception:
                    pass
                if not last_rot:
                    last_rot = os.path.getmtime(cookie_file)

    if not last_rot:
        return True

    return (time.time() - last_rot) >= max_age_sec


class CookieRotator(threading.Thread):
    def __init__(self, interval_sec: float = None):
        super().__init__(name="CookieRotatorThread", daemon=True)
        self.interval_sec = interval_sec
        self._stop_event = threading.Event()

    def run(self):
        try:
            if is_cookie_expiring(self.interval_sec):
                log("Cookie is expiring or missing __Secure-1PSIDTS, rotating now...")
                rotate_1psidts(force=True)
        except Exception as e:
            log(f"Initial cookie rotation check error: {e}")

        while not self._stop_event.is_set():
            if self.interval_sec is not None:
                interval = max(0.01, float(self.interval_sec))
            else:
                cfg = CONFIG.get("cookie_rotate_interval_sec")
                if isinstance(cfg, (list, tuple)) and len(cfg) == 2:
                    interval = random.uniform(float(cfg[0]), float(cfg[1]))
                elif cfg is not None and float(cfg) > 0:
                    interval = max(60.0, float(cfg) + random.uniform(-30, 30))
                else:
                    interval = random.uniform(3600, 7200)

            if self._stop_event.wait(timeout=interval):
                break

            try:
                rotate_1psidts(force=True)
            except Exception as e:
                log(f"Periodic cookie rotation error: {e}")

    def stop(self):
        self._stop_event.set()


def start_cookie_rotator(interval_sec: float = None) -> CookieRotator:
    global _global_rotator
    if _global_rotator and _global_rotator.is_alive():
        return _global_rotator
    _global_rotator = CookieRotator(interval_sec=interval_sec)
    _global_rotator.start()
    return _global_rotator


def stop_cookie_rotator() -> None:
    global _global_rotator
    if _global_rotator:
        _global_rotator.stop()
        _global_rotator = None


def fetch_gemini_page_tokens(include_defaults: bool = False) -> dict:
    """Fetch WIZ_global_data tokens (XSRF, build label, push_id, pctx, at) from Gemini /app."""
    cookie_str, _ = load_cookie()
    account_prefix = _account_prefix()
    url = f"https://gemini.google.com{account_prefix}/app"
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Encoding": "gzip, deflate",
        "Accept-Language": "en-US,en;q=0.9",
        "Referer": "https://gemini.google.com/",
    }
    if account_prefix:
        headers["X-Goog-AuthUser"] = str(CONFIG["auth_user"])
    if cookie_str:
        headers["Cookie"] = cookie_str

    req = urllib.request.Request(url, headers=headers)
    resp = urlopen_with_proxy(req, timeout=15)
    try:
        final_url = resp.geturl() if hasattr(resp, "geturl") else url
        raw_content = resp.read()
        html = decompress_response(raw_content, resp.headers.get("Content-Encoding"))
    finally:
        resp.close()

    if isinstance(final_url, str) and urllib.parse.urlparse(final_url).hostname not in (None, "gemini.google.com"):
        log(f"Gemini page redirected to non-Gemini host ({final_url[:80]}); cookies may be expired.")
        return {}

    tokens = {}
    for key, pattern in (
        ("xsrf_token", _SNLM0E_RE),
        ("gemini_bl", _CFB2H_RE),
        ("push_id", _PUSH_ID_RE),
        ("pctx", _PCTX_RE),
        ("at", _AT_RE),
    ):
        m = pattern.search(html)
        if m and m.group(1):
            tokens[key] = m.group(1)
    if include_defaults:
        tokens.setdefault("push_id", DEFAULT_PUSH_ID)
        tokens.setdefault("pctx", DEFAULT_PCTX)
    return tokens


def refresh_gemini_tokens(force: bool = False) -> bool:
    """Fetch fresh SNlM0e (xsrf_token) and cfb2h (gemini_bl) directly from gemini.google.com/app."""
    global _last_refresh_time
    with _refresh_lock:
        if not force and CONFIG.get("xsrf_token") and (time.time() - _last_refresh_time < 10.0):
            return True
        cookie_str, _ = load_cookie()
        if not cookie_str:
            return False
        try:
            tokens = fetch_gemini_page_tokens(include_defaults=False)
            if not tokens:
                return False
            bl_cand = tokens.get("gemini_bl")
            if bl_cand and not any(sig in bl_cand.lower() for sig in ("bard", "gemini")):
                log(
                    f"Ignoring non-Gemini page response (BL={bl_cand}); "
                    "cookies appear expired — please re-export gemini-auth.json."
                )
                return False

            page_toks = {k: tokens[k] for k in ("push_id", "pctx", "at") if k in tokens}
            if page_toks:
                try:
                    from .multimodal import set_cached_page_tokens
                    set_cached_page_tokens(page_toks)
                except Exception:
                    pass

            updated = False
            meta_updates = {}
            if tokens.get("xsrf_token"):
                CONFIG["xsrf_token"] = tokens["xsrf_token"]
                meta_updates["xsrf_token"] = tokens["xsrf_token"]
                updated = True
            if bl_cand:
                CONFIG["gemini_bl"] = bl_cand
                meta_updates["gemini_bl"] = bl_cand
                updated = True
            if page_toks:
                meta_updates["page_tokens"] = page_toks

            if updated:
                _last_refresh_time = time.time()
                xsrf_preview = (CONFIG.get("xsrf_token") or "")[:15] or "none"
                log(
                    f"Auto-refreshed tokens from Gemini Web: "
                    f"XSRF={xsrf_preview}..., BL={CONFIG.get('gemini_bl')}"
                )
                update_cookie_metadata(meta_updates)
            return updated
        except Exception as e:
            log(f"Failed to auto-refresh Gemini tokens: {e}")
            return False


def load_cookie() -> tuple:
    """Load cookie from file with mtime-based caching."""
    with _cookie_lock:
        cookie_file = _resolve_cookie_path(update_config=True)
        if not cookie_file or not os.path.exists(cookie_file):
            return _cookie_cache["str"], _cookie_cache["sapisid"]
        try:
            mtime = os.path.getmtime(cookie_file)
            if mtime == _cookie_cache["mtime"] and _cookie_cache["str"]:
                return _cookie_cache["str"], _cookie_cache["sapisid"]
            with open(cookie_file, "r", encoding="utf-8") as f:
                content = f.read().strip()
            last_rot = 0.0
            if content.startswith("{"):
                data = json.loads(content)
                cookie_str = data.get("cookie", "")
                sapisid = data.get("sapisid", "")
                last_rot = float(data.get("last_rotated", 0.0))
                if data.get("xsrf_token"):
                    CONFIG["xsrf_token"] = data["xsrf_token"]
                if data.get("gemini_bl"):
                    CONFIG["gemini_bl"] = data["gemini_bl"]
                if data.get("auth_user") is not None:
                    CONFIG["auth_user"] = data["auth_user"]
            else:
                cookie_str = content
                pairs = parse_cookie_string(cookie_str)
                sapisid = pairs.get("SAPISID", "")

            cookie_str = sanitize_cookie(cookie_str)
            pairs = parse_cookie_string(cookie_str)
            base_psid = pairs.get(COOKIE_1PSID)
            base_3psid = pairs.get("__Secure-3PSID")
            _cookie_cache.update({
                "str": cookie_str,
                "sapisid": sapisid or pairs.get("SAPISID"),
                "mtime": mtime,
                "base_1psid": base_psid or _cookie_cache.get("base_1psid"),
                "base_3psid": base_3psid or _cookie_cache.get("base_3psid"),
                "last_rotated": last_rot or _cookie_cache.get("last_rotated", 0.0),
            })
            return cookie_str, _cookie_cache["sapisid"]
        except Exception as e:
            log(f"Cookie load error: {e}")
            return _cookie_cache["str"], _cookie_cache["sapisid"]


def make_sapisidhash(sapisid: str) -> str:
    ts = int(time.time())
    h = hashlib.sha1(f"{ts} {sapisid} https://gemini.google.com".encode()).hexdigest()
    return f"SAPISIDHASH {ts}_{h}"


def _account_prefix() -> str:
    """Return the Gemini account path prefix for non-default Google accounts."""
    auth_user = CONFIG.get("auth_user")
    if auth_user is None or auth_user == "":
        return ""
    return f"/u/{auth_user}"


def _build_headers() -> dict:
    account_prefix = _account_prefix()
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Origin": "https://gemini.google.com",
        "Referer": f"https://gemini.google.com{account_prefix}/app",
        "X-Same-Domain": "1",
        "User-Agent": USER_AGENT,
    }
    if account_prefix:
        headers["X-Goog-AuthUser"] = str(CONFIG["auth_user"])
    cookie_str, _ = load_cookie()
    if cookie_str:
        headers["Cookie"] = cookie_str
    return headers


def _apply_chat_persistence_flags(inner: list) -> None:
    """Apply Gemini Web persistence flags to an outgoing request payload."""
    if CONFIG.get("temporary_chats", False):
        # Match Gemini Web temporary-chat requests.
        inner[41] = [1]
        inner[45] = 1
    else:
        inner[41] = [2]


def _build_payload(
    prompt: str,
    model_id: int,
    think_mode: int,
    file_refs: list = None,
    extra_fields: dict = None,
) -> str:
    inner = [None] * 102
    if file_refs:
        refs = [[[ref, 1, None, None]] for ref in file_refs]
        inner[0] = [prompt, 0, None, refs, None, None, 0]
    else:
        inner[0] = [prompt, 0, None, None, None, None, 0]
    inner[1] = ["en"]
    inner[2] = ["", "", "", None, None, None, None, None, None, ""]
    inner[6] = [0]
    inner[7] = 1
    inner[10] = 1
    inner[11] = 0
    inner[17] = [[think_mode]]
    inner[18] = 0
    inner[27] = 1
    inner[30] = [4]
    _apply_chat_persistence_flags(inner)
    inner[53] = 0
    inner[59] = str(uuid.uuid4())
    inner[61] = []
    inner[68] = 1
    inner[79] = model_id
    if extra_fields:
        for k, v in extra_fields.items():
            inner[k] = v
    outer = [None, json.dumps(inner, separators=(",", ":"))]
    params = {"f.req": json.dumps(outer, separators=(",", ":"))}
    if CONFIG.get("xsrf_token"):
        params["at"] = CONFIG["xsrf_token"]
    return urllib.parse.urlencode(params)


def _get_url() -> str:
    reqid = int(time.time()) % 1000000
    account_prefix = _account_prefix()
    return (
        f"https://gemini.google.com{account_prefix}/_/BardChatUi/data/"
        "assistant.lamda.BardFrontendService/StreamGenerate"
        f"?bl={CONFIG['gemini_bl']}&hl=en&_reqid={reqid}&rt=c"
    )


def clean_text(text: str, strip: bool = True) -> str:
    text = _CODE_EXEC_RE.sub("", text)
    text = _CARD_URL_RE.sub("", text)
    return text.strip() if strip else text


def _strip_incomplete_tail(text: str) -> str:
    """Trim an unclosed internal code/URL block at the end of a streaming snapshot."""
    text = _UNCLOSED_CODE_EXEC_RE.sub("", text)
    text = _UNCLOSED_CARD_URL_RE.sub("", text)
    return text


def _check_bard_error(text: str) -> None:
    _raise_if_bard_error(text)


def _parse_wrb_line(line: str) -> tuple[list[str], bool]:
    """Parse a single wrb.fr line once, returning (texts, is_turn_complete)."""
    if '"wrb.fr"' not in line:
        return [], False
    is_complete = ",true,6,1,null,null,null,3]" in line
    try:
        arr = json.loads(line)
        inner_str = arr[0][2]
        if not inner_str:
            return [], is_complete
        inner = json.loads(inner_str)
    except (json.JSONDecodeError, IndexError, TypeError):
        return [], is_complete

    if not isinstance(inner, list):
        return [], is_complete

    if not is_complete:
        if len(inner) > 14 and inner[14] is True:
            is_complete = True
        elif len(inner) > 63 and inner[63] == 3:
            is_complete = True

    if len(line) < 200 or len(inner_str) < 50 or len(inner) <= 4 or not inner[4]:
        return [], is_complete

    texts = []
    for part in inner[4]:
        if isinstance(part, list) and len(part) > 1 and part[1] and isinstance(part[1], list):
            for t in part[1]:
                if isinstance(t, str) and t:
                    texts.append(t)
    return texts, is_complete


def _extract_texts_from_line(line: str) -> list:
    """Parse a single wrb.fr line and return list of text strings found."""
    texts, _ = _parse_wrb_line(line)
    return texts


def _is_turn_complete(line: str) -> bool:
    """Detect if a wrb.fr line signifies the end of Gemini's response turn."""
    _, is_complete = _parse_wrb_line(line)
    return is_complete


def _raise_if_bard_error(text: str) -> None:
    """Raise GeminiThrottleError or RuntimeError if text contains a BardErrorInfo code."""
    if not text or "BardErrorInfo" not in text:
        return
    bard_err = _BARD_ERROR_RE.search(text)
    if not bard_err:
        return
    code = bard_err.group(1)
    msg = f"Gemini upstream rejected request: BardErrorInfo [{code}]"
    if code in THROTTLE_ERROR_CODES:
        raise GeminiThrottleError(msg)
    raise RuntimeError(msg)


def _retry_delay_for(exc: Exception, attempt: int) -> float:
    """Compute retry delay, using exponential backoff when throttled."""
    base = float(CONFIG.get("retry_delay_sec", 2))
    is_throttle = isinstance(exc, GeminiThrottleError) or (
        isinstance(exc, urllib.error.HTTPError) and exc.code == 429
    ) or (HAS_HTTPX and isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code == 429)
    if is_throttle:
        return min(60.0, max(base, 5.0) * (2 ** attempt))
    return base


def extract_response_text(raw: str) -> str:
    """Parse full response to get final text."""
    _raise_if_bard_error(raw)
    last_text = ""
    for line in raw.split("\n"):
        texts, _ = _parse_wrb_line(line)
        for t in texts:
            if len(t) > len(last_text):
                last_text = t
    return clean_text(last_text)


def _ensure_tokens() -> None:
    load_cookie()
    if not CONFIG.get("xsrf_token"):
        refresh_gemini_tokens()


def _recover_from_status(status_code: int, stream: bool = False) -> bool:
    """Attempt automatic recovery for auth/build-label HTTP errors."""
    ctx = " on stream" if stream else ""
    if status_code == 401:
        log(f"Received 401 Unauthorized{ctx}. Auto-rotating cookies and refreshing tokens...")
        rotated = rotate_1psidts(force=True)
        refreshed = refresh_gemini_tokens(force=True)
        return bool(rotated or refreshed)
    if status_code == 405:
        log(f"Received 405 Method Not Allowed{ctx}. Refreshing Gemini build label and tokens...")
        return bool(refresh_gemini_tokens(force=True))
    return False


def generate(
    prompt: str,
    model_id: int,
    think_mode: int,
    file_refs: list = None,
    extra_fields: dict = None,
) -> str:
    """Non-streaming generation with connection pooling (httpx) and retry."""
    _ensure_tokens()
    body = _build_payload(prompt, model_id, think_mode, file_refs, extra_fields)
    url = _get_url()
    headers = _build_headers()

    last_err = None
    for attempt in range(CONFIG["retry_attempts"]):
        try:
            if HAS_HTTPX:
                client = _get_httpx_client()
                with client.stream("POST", url, content=body, headers=headers) as resp:
                    if resp.status_code in (401, 405) and attempt < CONFIG["retry_attempts"] - 1:
                        if _recover_from_status(resp.status_code):
                            body = _build_payload(prompt, model_id, think_mode, file_refs, extra_fields)
                            url = _get_url()
                            headers = _build_headers()
                            continue
                    if resp.status_code >= 400:
                        try:
                            resp.read()
                            log(f"Gemini HTTP {resp.status_code} Error Details: {resp.text[:300]}")
                        except Exception:
                            pass
                    resp.raise_for_status()
                    last_text = ""
                    for line in resp.iter_lines():
                        if not line:
                            continue
                        _raise_if_bard_error(line)
                        texts, is_complete = _parse_wrb_line(line)
                        for t in texts:
                            if len(t) > len(last_text):
                                last_text = t
                        if last_text and is_complete:
                            break
                    return clean_text(last_text)

            req = urllib.request.Request(url, data=body.encode(), headers=headers, method="POST")
            resp = urlopen_with_proxy(req, timeout=CONFIG["request_timeout_sec"])
            try:
                last_text = ""
                while True:
                    line = resp.readline()
                    if not line:
                        break
                    if isinstance(line, bytes):
                        line = line.decode("utf-8", errors="replace")
                    elif not isinstance(line, str):
                        break
                    _raise_if_bard_error(line)
                    texts, is_complete = _parse_wrb_line(line)
                    for t in texts:
                        if len(t) > len(last_text):
                            last_text = t
                    if last_text and is_complete:
                        break
                if not last_text and hasattr(resp, "read"):
                    try:
                        raw = resp.read()
                        if isinstance(raw, bytes):
                            raw = raw.decode("utf-8", errors="replace")
                        if isinstance(raw, str) and raw:
                            last_text = extract_response_text(raw)
                    except RuntimeError:
                        raise
                    except Exception:
                        pass
                return clean_text(last_text)
            finally:
                resp.close()
        except urllib.error.HTTPError as e:
            last_err = e
            try:
                err_detail = e.read().decode("utf-8", errors="replace")[:300]
                log(f"Gemini HTTP {e.code} Error Details: {err_detail}")
            except Exception:
                pass
            finally:
                e.close()
            if e.code in (401, 405) and attempt < CONFIG["retry_attempts"] - 1:
                if _recover_from_status(e.code):
                    body = _build_payload(prompt, model_id, think_mode, file_refs, extra_fields)
                    url = _get_url()
                    headers = _build_headers()
                    continue
            if attempt < CONFIG["retry_attempts"] - 1:
                delay = _retry_delay_for(e, attempt)
                log(f"Retry {attempt + 1}/{CONFIG['retry_attempts']} in {delay:.1f}s: {e}")
                time.sleep(delay)
        except Exception as e:
            last_err = e
            if attempt < CONFIG["retry_attempts"] - 1:
                delay = _retry_delay_for(e, attempt)
                log(f"Retry {attempt + 1}/{CONFIG['retry_attempts']} in {delay:.1f}s: {e}")
                time.sleep(delay)
    raise last_err


def generate_stream(
    prompt: str,
    model_id: int,
    think_mode: int,
    file_refs: list = None,
    extra_fields: dict = None,
):
    """Streaming generation via httpx with retry on connection failure."""
    if not HAS_HTTPX:
        text = generate(prompt, model_id, think_mode, file_refs, extra_fields)
        if text:
            yield text
        return

    _ensure_tokens()
    body = _build_payload(prompt, model_id, think_mode, file_refs, extra_fields)
    url = _get_url()
    headers = _build_headers()
    client = _get_httpx_client()

    last_err = None
    emitted_raw_text = ""
    emitted_clean_text = ""
    for attempt in range(CONFIG["retry_attempts"]):
        try:
            with client.stream("POST", url, content=body, headers=headers) as resp:
                if resp.status_code in (401, 405) and attempt < CONFIG["retry_attempts"] - 1:
                    if _recover_from_status(resp.status_code, stream=True):
                        body = _build_payload(prompt, model_id, think_mode, file_refs, extra_fields)
                        url = _get_url()
                        headers = _build_headers()
                        continue
                resp.raise_for_status()
                buf = ""
                for chunk in resp.iter_text():
                    prev_tail = buf[-64:] if buf else ""
                    buf += chunk
                    _raise_if_bard_error(prev_tail + chunk)
                    while "\n" in buf:
                        line, buf = buf.split("\n", 1)
                        texts, is_complete = _parse_wrb_line(line)
                        for t in texts:
                            if t == emitted_raw_text or emitted_raw_text.startswith(t):
                                continue
                            if not t.startswith(emitted_raw_text):
                                raise RuntimeError("Gemini stream content changed during retry")
                            emitted_raw_text = t
                            clean_t = clean_text(_strip_incomplete_tail(t), strip=False)
                            if len(clean_t) > len(emitted_clean_text) and clean_t.startswith(emitted_clean_text):
                                delta = clean_t[len(emitted_clean_text):]
                                emitted_clean_text = clean_t
                                if delta:
                                    yield delta
                        if emitted_raw_text and is_complete:
                            final_clean = clean_text(emitted_raw_text, strip=False)
                            if len(final_clean) > len(emitted_clean_text) and final_clean.startswith(emitted_clean_text):
                                tail = final_clean[len(emitted_clean_text):]
                                emitted_clean_text = final_clean
                                if tail:
                                    yield tail
                            resp.close()
                            return
                if emitted_raw_text:
                    final_clean = clean_text(emitted_raw_text, strip=False)
                    if len(final_clean) > len(emitted_clean_text) and final_clean.startswith(emitted_clean_text):
                        tail = final_clean[len(emitted_clean_text):]
                        if tail:
                            yield tail
            return
        except Exception as e:
            last_err = e
            if attempt < CONFIG["retry_attempts"] - 1:
                delay = _retry_delay_for(e, attempt)
                log(f"Stream retry {attempt + 1}/{CONFIG['retry_attempts']} in {delay:.1f}s: {e}")
                time.sleep(delay)
    raise last_err
