"""Multimodal: Scotty resumable upload for Gemini image input."""
import base64
import gzip
import io
import json
import os
import re
import time
import urllib.request
from urllib.parse import urlparse

try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    HAS_HTTPX = False

from . import networking
from .config import CONFIG
from .gemini import load_cookie, make_sapisidhash, _get_ssl_ctx, log


def _get_page_tokens() -> dict:
    """Fetch WIZ_global_data tokens from Gemini page (Push-ID, X-Client-Pctx)."""
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Encoding": "gzip, deflate",
        "Accept-Language": "en-US,en;q=0.9",
        "Origin": "https://gemini.google.com",
        "Referer": "https://gemini.google.com/",
    }
    cookie_str, sapisid = load_cookie()
    if cookie_str:
        headers["Cookie"] = cookie_str
    if sapisid:
        headers["Authorization"] = make_sapisidhash(sapisid)
    try:
        req = urllib.request.Request("https://gemini.google.com/app", headers=headers)
        proxy = CONFIG.get("proxy")
        if proxy:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
                urllib.request.HTTPSHandler(context=_get_ssl_ctx()),
            )
            resp = opener.open(req, timeout=15)
        else:
            resp = urllib.request.urlopen(req, context=_get_ssl_ctx(), timeout=15)

        raw_content = resp.read()
        if resp.headers.get("Content-Encoding") == "gzip":
            try:
                html = gzip.decompress(raw_content).decode("utf-8", errors="ignore")
            except Exception:
                html = raw_content.decode("utf-8", errors="ignore")
        else:
            html = raw_content.decode("utf-8", errors="ignore")

        tokens = {}
        for key, pattern in [
            ("push_id", r'"qKIAYe":"([^"]+)"'),
            ("pctx", r'"Ylro7b":"([^"]+)"'),
            ("at", r'"thykhd":"([^"]+)"'),
        ]:
            m = re.search(pattern, html)
            if m:
                tokens[key] = m.group(1)
        if "push_id" not in tokens:
            tokens["push_id"] = "feeds/mcudyrk2a4khkz"
        if "pctx" not in tokens:
            tokens["pctx"] = "CgcSBWjK7pYx"
        return tokens
    except Exception as e:
        log(f"Page token fetch failed: {e}")
        return {}


_page_tokens_cache = {"tokens": {}, "ts": 0}


def set_cached_page_tokens(tokens: dict):
    if tokens:
        _page_tokens_cache["tokens"].update(tokens)
        _page_tokens_cache["ts"] = time.time()


def _cached_page_tokens() -> dict:
    now = time.time()
    # 1. Check in-memory cache (valid for 1 hour)
    if _page_tokens_cache["tokens"] and (now - _page_tokens_cache["ts"] < 3600):
        return _page_tokens_cache["tokens"]

    # 2. Check disk cookie_file if present
    cookie_file = CONFIG.get("cookie_file")
    if cookie_file and os.path.exists(cookie_file):
        try:
            with open(cookie_file, "r", encoding="utf-8") as f:
                cdata = json.load(f)
            disk_tokens = cdata.get("page_tokens")
            if disk_tokens and isinstance(disk_tokens, dict):
                if not disk_tokens.get("push_id"):
                    disk_tokens["push_id"] = "feeds/mcudyrk2a4khkz"
                if not disk_tokens.get("pctx"):
                    disk_tokens["pctx"] = "CgcSBWjK7pYx"
                _page_tokens_cache["tokens"] = disk_tokens
                _page_tokens_cache["ts"] = now
                return disk_tokens
        except Exception:
            pass

    # 3. Otherwise fetch from web
    tokens = _get_page_tokens()
    if tokens:
        _page_tokens_cache["tokens"] = tokens
        _page_tokens_cache["ts"] = now
        # Persist to cookie_file for instant future starts
        if cookie_file and os.path.exists(cookie_file):
            try:
                with open(cookie_file, "r", encoding="utf-8") as f:
                    cdata = json.load(f)
                cdata["page_tokens"] = tokens
                tmp = f"{cookie_file}.tmp.{os.getpid()}"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(cdata, f, indent=2, ensure_ascii=False)
                os.replace(tmp, cookie_file)
            except Exception:
                pass
    return _page_tokens_cache["tokens"]


def detect_image_mime(image_bytes: bytes, fallback: str = "image/png") -> str:
    """Infer a common raster image MIME type from its file signature."""
    if not isinstance(image_bytes, bytes):
        return fallback
    if image_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if image_bytes.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if image_bytes.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if image_bytes.startswith(b"RIFF") and image_bytes[8:12] == b"WEBP":
        return "image/webp"
    if image_bytes.startswith(b"BM"):
        return "image/bmp"
    if image_bytes.startswith((b"II*\x00", b"MM\x00*")):
        return "image/tiff"
    if len(image_bytes) >= 12 and image_bytes[4:8] == b"ftyp":
        brand = image_bytes[8:12]
        if brand in (b"avif", b"avis"):
            return "image/avif"
        if brand in (b"heic", b"heix", b"hevc", b"hevx"):
            return "image/heic"
    return fallback


def optimize_image_for_upload(image_bytes: bytes, max_dim: int = 2560, quality: int = 92) -> tuple[bytes, str]:
    """Preserve lossless image data for charts while safely resizing excessively large images (>5MB or >2560px)."""
    if not image_bytes:
        return image_bytes, "image/png"
    mime = detect_image_mime(image_bytes)
    # Most charts are under 5MB and do not need lossy compression or resizing
    if len(image_bytes) <= 5 * 1024 * 1024:
        try:
            from PIL import Image
            with Image.open(io.BytesIO(image_bytes)) as img:
                if max(img.size) <= max_dim:
                    return image_bytes, mime
        except Exception:
            return image_bytes, mime

    try:
        from PIL import Image
        with Image.open(io.BytesIO(image_bytes)) as img:
            if max(img.size) <= max_dim and len(image_bytes) <= 5 * 1024 * 1024:
                return image_bytes, mime
            if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info):
                bg = Image.new("RGB", img.size, (255, 255, 255))
                if img.mode == "P":
                    img = img.convert("RGBA")
                bg.paste(img, mask=img.split()[-1] if img.mode == "RGBA" else None)
                img = bg
            elif img.mode != "RGB":
                img = img.convert("RGB")
            if max(img.size) > max_dim:
                img.thumbnail((max_dim, max_dim), Image.Resampling.LANCZOS)
            out_buf = io.BytesIO()
            img.save(out_buf, format="JPEG", quality=quality, optimize=True)
            return out_buf.getvalue(), "image/jpeg"
    except Exception as e:
        log(f"Image optimization skipped: {e}")
        return image_bytes, mime


def upload_image(image_bytes: bytes, filename: str = "image.png", mime_type: str = "image/png") -> str:
    """Upload image via Scotty resumable upload. Returns file reference path."""
    tokens = _cached_page_tokens()
    push_id = tokens.get("push_id", "feeds/mcudyrk2a4khkz")
    pctx = tokens.get("pctx", "CgcSBWjK7pYx")

    cookie_str, sapisid = load_cookie()
    proxy = CONFIG.get("proxy")

    # Step 1: Resumable upload handshake headers
    start_headers = {
        "Push-ID": push_id,
        "X-Tenant-Id": "bard-storage",
        "X-Client-Pctx": pctx,
        "X-Goog-Upload-Header-Content-Length": str(len(image_bytes)),
        "X-Goog-Upload-Header-Content-Type": mime_type,
        "X-Goog-Upload-Protocol": "resumable",
        "X-Goog-Upload-Command": "start",
        "Content-Type": "application/x-www-form-urlencoded;charset=utf-8",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
        "Origin": "https://gemini.google.com",
        "Referer": "https://gemini.google.com/",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "cross-site",
    }
    if cookie_str:
        start_headers["Cookie"] = cookie_str
    if sapisid:
        start_headers["Authorization"] = make_sapisidhash(sapisid)

    start_url = "https://content-push.googleapis.com/upload/"

    # Step 2: Binary data finalize headers
    upload_headers = {
        "X-Goog-Upload-Command": "upload, finalize",
        "X-Goog-Upload-Offset": "0",
        "Content-Type": "application/octet-stream",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
        "Origin": "https://gemini.google.com",
        "Referer": "https://gemini.google.com/",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "cross-site",
    }

    # Fast path: httpx with connection reuse across handshake and binary transfer
    if HAS_HTTPX:
        try:
            transport = httpx.HTTPTransport(proxy=proxy) if proxy else None
            timeout = httpx.Timeout(connect=10.0, read=30.0, write=30.0, pool=10.0)
            with httpx.Client(transport=transport, timeout=timeout, verify=True) as client:
                resp = client.post(start_url, headers=start_headers)
                resp.raise_for_status()
                upload_url = resp.headers.get("X-Goog-Upload-URL") or resp.headers.get("x-goog-upload-url")
                if not upload_url:
                    raise RuntimeError(f"No upload URL in response headers: {dict(resp.headers)}")
                log(f"Upload session started: {upload_url[:80]}...")

                resp2 = client.post(upload_url, headers=upload_headers, content=image_bytes)
                resp2.raise_for_status()
                file_ref = resp2.text.strip()
                if not file_ref or not file_ref.startswith("/"):
                    raise RuntimeError(f"Invalid file reference: {file_ref[:100]}")
                log(f"Image uploaded: {filename} -> {file_ref[:50]}...")
                return file_ref
        except Exception as e:
            log(f"httpx upload encountered error ({e}), falling back to urllib")

    # Fallback path: urllib
    ctx = _get_ssl_ctx()
    req = urllib.request.Request(start_url, data=b"", headers=start_headers, method="POST")
    if proxy:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
            urllib.request.HTTPSHandler(context=ctx)
        )
        resp = opener.open(req, timeout=15)
    else:
        resp = urllib.request.urlopen(req, context=ctx, timeout=15)

    upload_url = resp.headers.get("X-Goog-Upload-URL") or resp.headers.get("x-goog-upload-url")
    if not upload_url:
        raise RuntimeError(f"No upload URL in response headers: {dict(resp.headers)}")

    log(f"Upload session started: {upload_url[:80]}...")

    req2 = urllib.request.Request(upload_url, data=image_bytes, headers=upload_headers, method="POST")
    if proxy:
        resp2 = opener.open(req2, timeout=30)
    else:
        resp2 = urllib.request.urlopen(req2, context=ctx, timeout=30)

    file_ref = resp2.read().decode().strip()
    if not file_ref or not file_ref.startswith("/"):
        raise RuntimeError(f"Invalid file reference: {file_ref[:100]}")

    log(f"Image uploaded: {filename} -> {file_ref[:50]}...")
    return file_ref


def fetch_image_bytes(url: str) -> bytes:
    """Fetch image from URL."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        log(f"Image fetch skipped for unsupported URL scheme: {parsed.scheme or 'none'}")
        return b""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        proxy = CONFIG.get("proxy")
        if proxy:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
                urllib.request.HTTPSHandler(context=_get_ssl_ctx()),
            )
            resp = opener.open(req, timeout=30)
        else:
            resp = urllib.request.urlopen(req, context=_get_ssl_ctx(), timeout=30)
        return resp.read()
    except Exception as e:
        log(f"Image fetch failed: {e}")
        return b""


def upload_images(images: list) -> list:
    """Upload parsed image parts and return Gemini file references. Returns None if no images."""
    if not images:
        return None
    file_refs = []
    for item in images:
        if not (isinstance(item, tuple) and len(item) == 2):
            continue
        data, mime = item
        if isinstance(data, str):
            data = fetch_image_bytes(data)
            mime = mime or "image/png"
        if not data:
            raise RuntimeError("image fetch failed")
        data, mime = optimize_image_for_upload(data)
        try:
            ref = upload_image(data, "image.png", mime or "image/png")
            file_refs.append(ref)
        except Exception as e:
            raise RuntimeError(f"image upload failed: {e}") from e
    return file_refs if file_refs else None

