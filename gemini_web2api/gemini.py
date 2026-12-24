"""Gemini StreamGenerate protocol implementation with httpx streaming and cookie rotation."""
import json
import time
import uuid
import re
import urllib.request
import urllib.parse
import urllib.error
import ssl
import os
import hashlib
import threading
import random
import gzip

from . import networking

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

_ssl_ctx = None
_cookie_cache = {"str": "", "sapisid": None, "mtime": 0, "base_1psid": None, "base_3psid": None, "last_rotated": 0.0}
_httpx_client = None
_rotation_lock = threading.Lock()
_last_rotation_time = 0.0
_global_rotator = None


def log(msg: str):
    if CONFIG["log_requests"]:
        import sys
        sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] {msg}\n")
        sys.stderr.flush()


def _get_ssl_ctx():
    global _ssl_ctx
    if _ssl_ctx is None:
        _ssl_ctx = ssl.create_default_context()
    return _ssl_ctx


def _get_httpx_client():
    global _httpx_client
    if _httpx_client is None and HAS_HTTPX:
        proxy = CONFIG.get("proxy")
        transport = httpx.HTTPTransport(proxy=proxy) if proxy else None
        _httpx_client = httpx.Client(transport=transport, timeout=CONFIG["request_timeout_sec"], verify=True)
    return _httpx_client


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
    cookies = parse_cookie_string(cookie_str)
    return cookies.get(name)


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
    pairs = [p.strip() for p in cookie_str.split(";") if "=" in p]
    filtered = []
    for pair in pairs:
        name, val = pair.split("=", 1)
        name_clean = name.strip()
        if name_clean in ("LSID", "__Host-1PLSID", "__Host-3PLSID"):
            continue
        filtered.append(f"{name_clean}={val.strip()}")
    return "; ".join(filtered)


def save_cookie_file(cookie_str: str, extra_data: dict = None) -> bool:
    """Persist cookie string to file (JSON or raw text) and update memory cache."""
    cookie_str = sanitize_cookie(cookie_str)
    cookies = parse_cookie_string(cookie_str)
    sapisid = cookies.get("SAPISID")
    now = time.time()

    _cookie_cache["str"] = cookie_str
    if sapisid:
        _cookie_cache["sapisid"] = sapisid
    if cookies.get(COOKIE_1PSID) and not _cookie_cache.get("base_1psid"):
        _cookie_cache["base_1psid"] = cookies[COOKIE_1PSID]
    if cookies.get("__Secure-3PSID") and not _cookie_cache.get("base_3psid"):
        _cookie_cache["base_3psid"] = cookies["__Secure-3PSID"]
    _cookie_cache["last_rotated"] = now

    cookie_file = CONFIG.get("cookie_file")
    if not cookie_file:
        return True

    resolved_path = cookie_file
    if not os.path.isabs(resolved_path) and not os.path.exists(resolved_path):
        alt = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), resolved_path)
        if os.path.exists(alt):
            resolved_path = alt

    tmp_path = f"{resolved_path}.tmp.{os.getpid()}"
    try:
        is_json = False
        data = {}
        if os.path.exists(resolved_path):
            with open(resolved_path, "r", encoding="utf-8") as f:
                content = f.read().strip()
            if content.startswith("{"):
                try:
                    data = json.loads(content)
                    is_json = True
                except Exception:
                    is_json = False
        elif resolved_path.endswith(".json"):
            is_json = True

        parent_dir = os.path.dirname(os.path.abspath(resolved_path))
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)

        if is_json:
            data["cookie"] = cookie_str
            data["last_rotated"] = int(now)
            if sapisid:
                data["sapisid"] = sapisid
            if extra_data:
                data.update(extra_data)
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
                f.write("\n")
        else:
            with open(tmp_path, "w", encoding="utf-8") as f:
                f.write(cookie_str)

        os.replace(tmp_path, resolved_path)
        _cookie_cache["mtime"] = os.path.getmtime(resolved_path)
        return True
    except Exception as e:
        log(f"Failed to save cookie file to {resolved_path}: {e}")
        return False
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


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
        base_psid = _cookie_cache.get("base_1psid") or cookies.get(COOKIE_1PSID)
        base_3psid = _cookie_cache.get("base_3psid") or cookies.get("__Secure-3PSID")
        if not base_psid:
            log("Cookie rotation skipped: __Secure-1PSID not found.")
            return None

        _cookie_cache["base_1psid"] = base_psid
        if base_3psid:
            _cookie_cache["base_3psid"] = base_3psid

        now = time.time()
        effective_last_rot = max(_last_rotation_time, _cookie_cache.get("last_rotated", 0.0))
        if not force and effective_last_rot and (now - effective_last_rot < 60):
            log("Cookie rotation skipped: last rotated < 60s ago.")
            return cookies.get(COOKIE_1PSIDTS)
        if not force and cookies.get(COOKIE_1PSIDTS) and not is_cookie_expiring():
            log("Cookie rotation skipped: cookies are valid and not expiring.")
            return cookies.get(COOKIE_1PSIDTS)

        req_headers = {
            "Content-Type": "application/json",
            "Origin": "https://accounts.google.com",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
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
                ctx = _get_ssl_ctx()
                req = urllib.request.Request(
                    ENDPOINT_ROTATE_COOKIES,
                    data=ROTATE_COOKIES_DATA.encode("utf-8"),
                    headers=req_headers,
                    method="POST",
                )
                if proxy:
                    opener = urllib.request.build_opener(
                        urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
                        urllib.request.HTTPSHandler(context=ctx),
                    )
                    resp = opener.open(req, timeout=timeout)
                else:
                    resp = urllib.request.urlopen(req, context=ctx, timeout=timeout)
                set_cookie_headers = resp.headers.get_all("Set-Cookie") or []
        except urllib.error.HTTPError as e:
            if e.code == 401:
                log("RotateCookies 401 Unauthorized: __Secure-1PSID is invalid or expired.")
                return None
            log(f"RotateCookies HTTP error: {e}")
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

    last_rot = max(_cookie_cache.get("last_rotated", 0.0), _last_rotation_time)
    if not last_rot:
        cookie_file = CONFIG.get("cookie_file")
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


def refresh_gemini_tokens(force: bool = False) -> bool:
    """Fetch fresh SNlM0e (xsrf_token) and cfb2h (gemini_bl) directly from gemini.google.com/app."""
    cookie_str, _ = load_cookie()
    if not cookie_str:
        return False
    try:
        account_prefix = _account_prefix()
        url = f"https://gemini.google.com{account_prefix}/app"
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Cookie": cookie_str,
            "Accept-Encoding": "gzip, deflate",
        }
        if account_prefix:
            headers["X-Goog-AuthUser"] = str(CONFIG["auth_user"])
        req = urllib.request.Request(url, headers=headers)
        ctx = _get_ssl_ctx()
        proxy = CONFIG.get("proxy")
        if proxy:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
                urllib.request.HTTPSHandler(context=ctx)
            )
            resp = opener.open(req, timeout=15)
        else:
            resp = urllib.request.urlopen(req, context=ctx, timeout=15)
        final_url = resp.geturl() if hasattr(resp, "geturl") else url
        if "accounts.google.com" in final_url:
            log("Auto-refresh skipped: Gemini redirected to Google sign-in (cookies incomplete or expired).")
            return False
        raw_content = resp.read()
        if resp.headers.get("Content-Encoding") == "gzip":
            try:
                html = gzip.decompress(raw_content).decode("utf-8", errors="replace")
            except Exception:
                html = raw_content.decode("utf-8", errors="replace")
        else:
            html = raw_content.decode("utf-8", errors="replace")

        m_sn = re.search(r'"SNlM0e":\s*"([^"]+)"', html)
        m_bl = re.search(r'"cfb2h":\s*"([^"]+)"', html)
        m_push = re.search(r'"qKIAYe":"([^"]+)"', html)
        m_pctx = re.search(r'"Ylro7b":"([^"]+)"', html)
        m_at = re.search(r'"thykhd":"([^"]+)"', html)

        page_toks = {}
        if m_push:
            page_toks["push_id"] = m_push.group(1)
        if m_pctx:
            page_toks["pctx"] = m_pctx.group(1)
        if m_at:
            page_toks["at"] = m_at.group(1)
        if page_toks:
            try:
                from .multimodal import set_cached_page_tokens
                set_cached_page_tokens(page_toks)
            except Exception:
                pass

        updated = False
        if m_sn and m_sn.group(1):
            CONFIG["xsrf_token"] = m_sn.group(1)
            updated = True
        if m_bl and m_bl.group(1):
            bl_cand = m_bl.group(1)
            if any(sig in bl_cand.lower() for sig in ("bard", "gemini")):
                CONFIG["gemini_bl"] = bl_cand
                updated = True
            else:
                log(f"Ignoring non-Gemini BL candidate from page: {bl_cand}")
        if updated:
            xsrf_preview = (CONFIG.get("xsrf_token") or "")[:15] or "none"
            log(f"Auto-refreshed tokens from Gemini Web: XSRF={xsrf_preview}..., BL={CONFIG.get('gemini_bl')}")
            cookie_file = CONFIG.get("cookie_file")
            if cookie_file and os.path.exists(cookie_file):
                try:
                    with open(cookie_file, "r", encoding="utf-8") as f:
                        cdata = json.load(f)
                    if isinstance(cdata, dict):
                        if CONFIG.get("xsrf_token"):
                            cdata["xsrf_token"] = CONFIG["xsrf_token"]
                        if CONFIG.get("gemini_bl"):
                            cdata["gemini_bl"] = CONFIG["gemini_bl"]
                        if page_toks:
                            cdata["page_tokens"] = page_toks
                        tmp = f"{cookie_file}.tmp.{os.getpid()}"
                        with open(tmp, "w", encoding="utf-8") as f:
                            json.dump(cdata, f, indent=2, ensure_ascii=False)
                        os.replace(tmp, cookie_file)
                except Exception:
                    pass
        return updated
    except Exception as e:
        log(f"Failed to auto-refresh Gemini tokens: {e}")
        return False


def load_cookie() -> tuple:
    """Load cookie from file with mtime-based caching."""
    cookie_file = CONFIG.get("cookie_file")
    if not cookie_file:
        return _cookie_cache["str"], _cookie_cache["sapisid"]
    if not os.path.isabs(cookie_file) and not os.path.exists(cookie_file):
        alt = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), cookie_file)
        if os.path.exists(alt):
            cookie_file = alt
            CONFIG["cookie_file"] = alt
    if not os.path.exists(cookie_file):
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
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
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


def _build_payload(prompt: str, model_id: int, think_mode: int, file_refs: list = None, extra_fields: dict = None) -> str:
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
    outer = [None, json.dumps(inner)]
    params = {"f.req": json.dumps(outer)}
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
    text = re.sub(
        r'```(?:python|javascript|text)\?code_(?:reference|stdout)&code_event_index=\d+\n.*?```\n?',
        '', text, flags=re.DOTALL
    )
    text = re.sub(
        r'(?:!?\[[^\]]*\]\(https?://(?:[a-zA-Z0-9_-]+\.)?googleusercontent\.com/(?:card_content|generated_image|image_generation)[^\)]*\)'
        r'|\[?https?://(?:[a-zA-Z0-9_-]+\.)?googleusercontent\.com/(?:card_content|generated_image|image_generation)[^\]\s]*\]?)\n?',
        '', text
    )
    return text.strip() if strip else text


def _extract_texts_from_line(line: str) -> list:
    """Parse a single wrb.fr line and return list of text strings found."""
    if '"wrb.fr"' not in line or len(line) < 200:
        return []
    try:
        arr = json.loads(line)
        inner_str = arr[0][2]
        if not inner_str or len(inner_str) < 50:
            return []
        inner = json.loads(inner_str)
        if not (isinstance(inner, list) and len(inner) > 4 and inner[4]):
            return []
        texts = []
        for part in inner[4]:
            if isinstance(part, list) and len(part) > 1 and part[1] and isinstance(part[1], list):
                for t in part[1]:
                    if isinstance(t, str) and t:
                        texts.append(t)
        return texts
    except (json.JSONDecodeError, IndexError, TypeError):
        return []


def _is_turn_complete(line: str) -> bool:
    """Detect if a wrb.fr line signifies the end of Gemini's response turn."""
    if '"wrb.fr"' not in line:
        return False
    # Fast check for completion marker in full response
    if ',true,6,1,null,null,null,3]' in line:
        return True
    try:
        arr = json.loads(line)
        inner_str = arr[0][2]
        if not inner_str:
            return False
        inner = json.loads(inner_str)
        if isinstance(inner, list):
            # In Gemini Web, final response chunk has inner[14] is True
            if len(inner) > 14 and inner[14] is True:
                return True
            if len(inner) > 63 and inner[63] == 3:
                return True
    except Exception:
        pass
    return False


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
        for t in _extract_texts_from_line(line):
            if len(t) > len(last_text):
                last_text = t
    return clean_text(last_text)


def generate(prompt: str, model_id: int, think_mode: int, file_refs: list = None, extra_fields: dict = None) -> str:
    """Non-streaming generation with retry."""
    load_cookie()  # Refresh tokens and bl FIRST
    if not CONFIG.get("xsrf_token"):
        refresh_gemini_tokens()
    body = _build_payload(prompt, model_id, think_mode, file_refs, extra_fields).encode()
    url = _get_url()
    headers = _build_headers()
    ctx = _get_ssl_ctx()
    proxy = CONFIG.get("proxy")

    last_err = None
    for attempt in range(CONFIG["retry_attempts"]):
        try:
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            if proxy:
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
                    urllib.request.HTTPSHandler(context=ctx)
                )
                resp = opener.open(req, timeout=CONFIG["request_timeout_sec"])
            else:
                resp = urllib.request.urlopen(req, context=ctx, timeout=CONFIG["request_timeout_sec"])

            last_text = ""
            while True:
                line = resp.readline()
                if not line:
                    break
                if isinstance(line, bytes):
                    line = line.decode("utf-8", errors="replace")
                elif not isinstance(line, str):
                    break
                if "BardErrorInfo" in line and _BARD_ERROR_RE.search(line):
                    resp.close()
                    _raise_if_bard_error(line)
                for t in _extract_texts_from_line(line):
                    if len(t) > len(last_text):
                        last_text = t
                if last_text and _is_turn_complete(line):
                    break
            if not last_text and hasattr(resp, "read"):
                try:
                    raw = resp.read()
                    if isinstance(raw, bytes):
                        raw = raw.decode("utf-8", errors="replace")
                    if isinstance(raw, str) and raw:
                        last_text = extract_response_text(raw)
                except RuntimeError:
                    resp.close()
                    raise
                except Exception:
                    pass
            resp.close()
            return clean_text(last_text)
        except urllib.error.HTTPError as e:
            last_err = e
            try:
                err_detail = e.read().decode("utf-8", errors="replace")[:300]
                log(f"Gemini HTTP {e.code} Error Details: {err_detail}")
            except Exception:
                pass
            if e.code == 401 and attempt < CONFIG["retry_attempts"] - 1:
                log("Received 401 Unauthorized from Gemini. Auto-rotating cookies and refreshing tokens...")
                rotated = rotate_1psidts(force=True)
                refreshed = refresh_gemini_tokens(force=True)
                if rotated or refreshed:
                    body = _build_payload(prompt, model_id, think_mode, file_refs, extra_fields).encode()
                    url = _get_url()
                    headers = _build_headers()
                    continue
            if attempt < CONFIG["retry_attempts"] - 1:
                delay = _retry_delay_for(e, attempt)
                log(f"Retry {attempt+1}/{CONFIG['retry_attempts']} in {delay:.1f}s: {e}")
                time.sleep(delay)
        except Exception as e:
            last_err = e
            if attempt < CONFIG["retry_attempts"] - 1:
                delay = _retry_delay_for(e, attempt)
                log(f"Retry {attempt+1}/{CONFIG['retry_attempts']} in {delay:.1f}s: {e}")
                time.sleep(delay)
    raise last_err


def generate_stream(prompt: str, model_id: int, think_mode: int, file_refs: list = None, extra_fields: dict = None):
    """Streaming generation via httpx with retry on connection failure."""
    load_cookie()  # Refresh tokens and bl FIRST
    if not CONFIG.get("xsrf_token"):
        refresh_gemini_tokens()
    if not HAS_HTTPX:
        text = generate(prompt, model_id, think_mode, file_refs, extra_fields)
        if text:
            yield text
        return

    body = _build_payload(prompt, model_id, think_mode, file_refs, extra_fields)
    url = _get_url()
    headers = _build_headers()
    client = _get_httpx_client()

    last_err = None
    emitted_raw_text = ""
    for attempt in range(CONFIG["retry_attempts"]):
        try:
            with client.stream("POST", url, content=body, headers=headers) as resp:
                if resp.status_code == 401 and attempt < CONFIG["retry_attempts"] - 1:
                    log("Received 401 Unauthorized on stream. Auto-rotating cookies and refreshing tokens...")
                    rotated = rotate_1psidts(force=True)
                    refreshed = refresh_gemini_tokens(force=True)
                    if rotated or refreshed:
                        body = _build_payload(prompt, model_id, think_mode, file_refs, extra_fields)
                        url = _get_url()
                        headers = _build_headers()
                        continue
                resp.raise_for_status()
                buf = ""
                for chunk in resp.iter_text():
                    buf += chunk
                    if "BardErrorInfo" in buf:
                        _raise_if_bard_error(buf)
                    while "\n" in buf:
                        line, buf = buf.split("\n", 1)
                        for t in _extract_texts_from_line(line):
                            if t == emitted_raw_text or emitted_raw_text.startswith(t):
                                continue
                            if not t.startswith(emitted_raw_text):
                                raise RuntimeError("Gemini stream content changed during retry")
                            delta = clean_text(t[len(emitted_raw_text):], strip=False)
                            emitted_raw_text = t
                            if delta:
                                yield delta
                        if emitted_raw_text and _is_turn_complete(line):
                            resp.close()
                            return
            return
        except Exception as e:
            last_err = e
            if attempt < CONFIG["retry_attempts"] - 1:
                delay = _retry_delay_for(e, attempt)
                log(f"Stream retry {attempt+1}/{CONFIG['retry_attempts']} in {delay:.1f}s: {e}")
                time.sleep(delay)
    raise last_err
