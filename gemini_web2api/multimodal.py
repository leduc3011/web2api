"""Multimodal: Scotty resumable upload for Gemini image input."""
from __future__ import annotations

import io
import json
import os
import threading
import time
import urllib.request
from urllib.parse import urlparse

try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    HAS_HTTPX = False

from . import networking  # noqa: F401 - applies IPv4-first DNS preference on import
from .config import CONFIG
from .gemini import (
    DEFAULT_PCTX,
    DEFAULT_PUSH_ID,
    USER_AGENT,
    _resolve_cookie_path,
    fetch_gemini_page_tokens,
    load_cookie,
    log,
    make_sapisidhash,
    update_cookie_metadata,
    urlopen_with_proxy,
)

_MAX_IMAGE_BYTES = 5 * 1024 * 1024
_MAX_FETCH_BYTES = 25 * 1024 * 1024

_page_tokens_cache = {"tokens": {}, "ts": 0.0}
_page_tokens_lock = threading.Lock()
_upload_client = None
_upload_client_proxy = None
_upload_client_lock = threading.Lock()


def _get_upload_client():
    global _upload_client, _upload_client_proxy
    if not HAS_HTTPX:
        return None
    proxy = CONFIG.get("proxy")
    if _upload_client is None or _upload_client_proxy != proxy:
        with _upload_client_lock:
            if _upload_client is None or _upload_client_proxy != proxy:
                transport = httpx.HTTPTransport(proxy=proxy) if proxy else None
                timeout = httpx.Timeout(connect=10.0, read=30.0, write=30.0, pool=10.0)
                _upload_client = httpx.Client(transport=transport, timeout=timeout, verify=True)
                _upload_client_proxy = proxy
    return _upload_client


def _get_page_tokens() -> dict:
    """Fetch WIZ_global_data tokens from Gemini page (Push-ID, X-Client-Pctx)."""
    try:
        tokens = fetch_gemini_page_tokens(include_defaults=True)
        return {k: tokens[k] for k in ("push_id", "pctx", "at") if k in tokens}
    except Exception as e:
        log(f"Page token fetch failed: {e}")
        return {}


def set_cached_page_tokens(tokens: dict):
    if tokens:
        with _page_tokens_lock:
            _page_tokens_cache["tokens"].update(tokens)
            _page_tokens_cache["ts"] = time.time()


def _cached_page_tokens() -> dict:
    now = time.time()
    # 1. Check in-memory cache (valid for 1 hour)
    with _page_tokens_lock:
        if _page_tokens_cache["tokens"] and (now - _page_tokens_cache["ts"] < 3600):
            return dict(_page_tokens_cache["tokens"])

    # 2. Check disk cookie_file if present
    cookie_file = _resolve_cookie_path()
    if cookie_file and os.path.exists(cookie_file):
        try:
            with open(cookie_file, "r", encoding="utf-8") as f:
                cdata = json.load(f)
            disk_tokens = cdata.get("page_tokens") if isinstance(cdata, dict) else None
            if disk_tokens and isinstance(disk_tokens, dict):
                disk_tokens = dict(disk_tokens)
                disk_tokens.setdefault("push_id", DEFAULT_PUSH_ID)
                disk_tokens.setdefault("pctx", DEFAULT_PCTX)
                with _page_tokens_lock:
                    _page_tokens_cache["tokens"] = disk_tokens
                    _page_tokens_cache["ts"] = now
                return dict(disk_tokens)
        except Exception:
            pass

    # 3. Otherwise fetch from web
    tokens = _get_page_tokens()
    if tokens:
        with _page_tokens_lock:
            _page_tokens_cache["tokens"] = tokens
            _page_tokens_cache["ts"] = now
        update_cookie_metadata({"page_tokens": tokens})
        return dict(tokens)

    with _page_tokens_lock:
        return dict(_page_tokens_cache["tokens"])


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


def optimize_image_for_upload(
    image_bytes: bytes,
    mime_type: str | None = None,
    max_dim: int = 2560,
    quality: int = 92,
) -> tuple[bytes, str]:
    """Preserve lossless image data while safely resizing excessively large images (>5MB or >max_dim)."""
    fallback_mime = mime_type or "image/png"
    if not image_bytes:
        return image_bytes, fallback_mime
    mime = detect_image_mime(image_bytes, fallback_mime)

    try:
        from PIL import Image
    except ImportError:
        return image_bytes, mime

    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            if len(image_bytes) <= _MAX_IMAGE_BYTES and max(img.size) <= max_dim:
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


def _extract_upload_url(headers) -> str:
    upload_url = headers.get("X-Goog-Upload-URL") or headers.get("x-goog-upload-url")
    if not upload_url:
        raise RuntimeError(f"No upload URL in response headers: {dict(headers)}")
    return upload_url


def _validate_file_ref(text: str, filename: str) -> str:
    file_ref = text.strip()
    if not file_ref or not file_ref.startswith("/"):
        raise RuntimeError(f"Invalid file reference: {file_ref[:100]}")
    log(f"Image uploaded: {filename} -> {file_ref[:50]}...")
    return file_ref


def upload_image(image_bytes: bytes, filename: str = "image.png", mime_type: str = "image/png") -> str:
    """Upload image via Scotty resumable upload. Returns file reference path."""
    tokens = _cached_page_tokens()
    push_id = tokens.get("push_id", DEFAULT_PUSH_ID)
    pctx = tokens.get("pctx", DEFAULT_PCTX)

    cookie_str, sapisid = load_cookie()
    common_headers = {
        "User-Agent": USER_AGENT,
        "Origin": "https://gemini.google.com",
        "Referer": "https://gemini.google.com/",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "cross-site",
    }

    # Step 1: Resumable upload handshake headers
    start_headers = {
        **common_headers,
        "Push-ID": push_id,
        "X-Tenant-Id": "bard-storage",
        "X-Client-Pctx": pctx,
        "X-Goog-Upload-Header-Content-Length": str(len(image_bytes)),
        "X-Goog-Upload-Header-Content-Type": mime_type,
        "X-Goog-Upload-Protocol": "resumable",
        "X-Goog-Upload-Command": "start",
        "Content-Type": "application/x-www-form-urlencoded;charset=utf-8",
    }
    if cookie_str:
        start_headers["Cookie"] = cookie_str
    if sapisid:
        start_headers["Authorization"] = make_sapisidhash(sapisid)

    start_url = "https://content-push.googleapis.com/upload/"

    # Step 2: Binary data finalize headers
    upload_headers = {
        **common_headers,
        "X-Goog-Upload-Command": "upload, finalize",
        "X-Goog-Upload-Offset": "0",
        "Content-Type": "application/octet-stream",
    }

    # Fast path: pooled httpx client with connection reuse across uploads
    client = _get_upload_client()
    if client is not None:
        try:
            resp = client.post(start_url, headers=start_headers)
            resp.raise_for_status()
            upload_url = _extract_upload_url(resp.headers)
            log(f"Upload session started: {upload_url[:80]}...")

            resp2 = client.post(upload_url, headers=upload_headers, content=image_bytes)
            resp2.raise_for_status()
            return _validate_file_ref(resp2.text, filename)
        except (httpx.TransportError, OSError) as e:
            log(f"httpx upload transport error ({e}), falling back to urllib")

    # Fallback path: urllib
    req = urllib.request.Request(start_url, data=b"", headers=start_headers, method="POST")
    resp = urlopen_with_proxy(req, timeout=15)
    try:
        upload_url = _extract_upload_url(resp.headers)
    finally:
        resp.close()

    log(f"Upload session started: {upload_url[:80]}...")

    req2 = urllib.request.Request(upload_url, data=image_bytes, headers=upload_headers, method="POST")
    resp2 = urlopen_with_proxy(req2, timeout=30)
    try:
        return _validate_file_ref(resp2.read().decode("utf-8", errors="replace"), filename)
    finally:
        resp2.close()


def fetch_image_bytes(url: str, max_bytes: int = _MAX_FETCH_BYTES) -> bytes:
    """Fetch image from URL with a safety size cap."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        log(f"Image fetch skipped for unsupported URL scheme: {parsed.scheme or 'none'}")
        return b""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        resp = urlopen_with_proxy(req, timeout=30)
        try:
            data = resp.read(max_bytes + 1)
            if len(data) > max_bytes:
                log(f"Image fetch aborted: response exceeds {max_bytes} bytes")
                return b""
            return data
        finally:
            resp.close()
    except Exception as e:
        log(f"Image fetch failed: {e}")
        return b""


def upload_images(images: list) -> list | None:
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
        data, mime = optimize_image_for_upload(data, mime)
        try:
            ref = upload_image(data, "image.png", mime or "image/png")
            file_refs.append(ref)
        except Exception as e:
            raise RuntimeError(f"image upload failed: {e}") from e
    return file_refs if file_refs else None
