#!/usr/bin/env python3
"""CLI smoke test for gemini-web2api (text + image, streaming & non-streaming).

Usage:
    python temporary_test/test_api.py
    python temporary_test/test_api.py --model gemini-flash --only all
    python temporary_test/test_api.py --only image
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = ROOT_DIR / "config.json"
DEFAULT_IMAGES = [
    Path(__file__).resolve().parent / "chart.png",
    Path(__file__).resolve().parent / "chart1.png",
]

# Bypass any system HTTP proxy when talking to localhost.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _load_defaults() -> tuple[str, str, str]:
    base_url = "http://127.0.0.1:8081"
    api_key = ""
    model = "gemini-flash"
    if DEFAULT_CONFIG.exists():
        try:
            cfg = json.loads(DEFAULT_CONFIG.read_text(encoding="utf-8"))
            host = cfg.get("host") or "127.0.0.1"
            if host in ("0.0.0.0", "::"):
                host = "127.0.0.1"
            port = cfg.get("port") or 8081
            base_url = f"http://{host}:{port}"
            keys = cfg.get("api_keys") or []
            if keys:
                api_key = keys[0]
            if cfg.get("default_model"):
                model = cfg["default_model"]
        except Exception as e:
            print(f"[WARN] Could not parse config.json: {e}")
    return base_url, api_key, model


def _encode_image(path: Path) -> tuple[str, str]:
    data = path.read_bytes()
    ext = path.suffix.lower()
    mime = {
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".webp": "image/webp",
        ".gif": "image/gif",
    }.get(ext, "image/png")
    return base64.b64encode(data).decode("ascii"), mime


def _headers(api_key: str) -> dict[str, str]:
    h = {"Content-Type": "application/json"}
    if api_key:
        h["Authorization"] = f"Bearer {api_key}"
    return h


def _http_json(method: str, url: str, headers: dict[str, str], payload: dict | None, timeout: float):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    t0 = time.perf_counter()
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw), time.perf_counter() - t0
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = raw
        raise RuntimeError(f"HTTP {e.code}: {str(body)[:300]}") from e


def _http_sse_chat(url: str, headers: dict[str, str], payload: dict, timeout: float):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    t0 = time.perf_counter()
    ttft = None
    parts: list[str] = []
    chunks = 0
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line.startswith("data:"):
                    continue
                item = line[5:].strip()
                if item == "[DONE]":
                    break
                obj = json.loads(item)
                choices = obj.get("choices") or []
                if not choices:
                    continue
                content = (choices[0].get("delta") or {}).get("content")
                if content:
                    if ttft is None:
                        ttft = time.perf_counter() - t0
                    parts.append(content)
                    chunks += 1
        return resp.status, "".join(parts), chunks, ttft, time.perf_counter() - t0
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {e.code}: {raw[:300]}") from e


def _preview(text: str, limit: int = 220) -> str:
    clean = " ".join((text or "").split())
    return clean[:limit] + ("..." if len(clean) > limit else "")


def run_test(name: str, fn) -> bool:
    print(f"\n=== {name} ===")
    try:
        detail = fn()
        print(f"[PASS] {detail}")
        return True
    except Exception as e:
        print(f"[FAIL] {e}")
        return False


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    def_url, def_key, def_model = _load_defaults()
    parser = argparse.ArgumentParser(description="Smoke test gemini-web2api text & image endpoints.")
    parser.add_argument("--base-url", default=def_url, help=f"Server URL (default: {def_url})")
    parser.add_argument("--api-key", default=def_key, help="API key (default: from config.json)")
    parser.add_argument("--model", default=def_model, help=f"Model ID (default: {def_model})")
    parser.add_argument("--timeout", type=float, default=120.0, help="Per-request timeout in seconds")
    parser.add_argument("--images", nargs=2, type=Path, default=DEFAULT_IMAGES, help="Two image paths")
    parser.add_argument(
        "--only",
        choices=("all", "text", "image", "google"),
        default="all",
        help="Run a subset of tests",
    )
    args = parser.parse_args()

    base_url = args.base_url.rstrip("/")
    hdrs = _headers(args.api_key)
    img1, img2 = args.images[0], args.images[1]
    for p in (img1, img2):
        if not p.exists():
            print(f"[ERROR] Image not found: {p}")
            return 2

    print(f"Target : {base_url}")
    print(f"Model  : {args.model}")
    print(f"Auth   : {'enabled' if args.api_key else 'none'}")
    print(f"Images : {img1.name} ({img1.stat().st_size:,} B), {img2.name} ({img2.stat().st_size:,} B)")

    img1_b64, img1_mime = _encode_image(img1)
    img2_b64, img2_mime = _encode_image(img2)
    results: list[tuple[str, bool]] = []

    def check(name: str, fn):
        results.append((name, run_test(name, fn)))

    # 1. Health & models
    def t_models():
        status, body, dt = _http_json("GET", f"{base_url}/v1/models", hdrs, None, timeout=15)
        ids = [m.get("id") for m in body.get("data", [])]
        if status != 200 or not ids:
            raise RuntimeError(f"Unexpected response: status={status} body={body}")
        return f"HTTP {status} in {dt:.2f}s | {len(ids)} models: {', '.join(ids)}"

    check("1. GET /v1/models", t_models)

    if args.only in ("all", "text"):
        # 2. Text non-stream
        def t_text_sync():
            payload = {
                "model": args.model,
                "messages": [{"role": "user", "content": "Trả lời ngắn gọn 1 câu: 2 + 3 bằng mấy?"}],
                "stream": False,
            }
            status, body, dt = _http_json("POST", f"{base_url}/v1/chat/completions", hdrs, payload, args.timeout)
            text = body["choices"][0]["message"].get("content") or ""
            if not text.strip():
                raise RuntimeError(f"Empty content: {body}")
            return f"HTTP {status} in {dt:.2f}s | {len(text)} chars | Reply: {_preview(text)}"

        # 3. Text stream
        def t_text_stream():
            payload = {
                "model": args.model,
                "messages": [{"role": "user", "content": "Liệt kê 3 lợi ích của cache HTTP, mỗi ý 1 dòng ngắn."}],
                "stream": True,
            }
            status, text, chunks, ttft, dt = _http_sse_chat(
                f"{base_url}/v1/chat/completions", hdrs, payload, args.timeout
            )
            if not text.strip():
                raise RuntimeError("Empty streamed response")
            ttft_s = f"{ttft:.2f}s" if ttft is not None else "n/a"
            return f"HTTP {status} | TTFT={ttft_s}, total={dt:.2f}s, chunks={chunks} | Reply: {_preview(text)}"

        check("2. Text (OpenAI non-stream)", t_text_sync)
        check("3. Text (OpenAI SSE stream)", t_text_stream)

    if args.only in ("all", "image"):
        # 4. Single image (non-stream)
        def t_single_image():
            payload = {
                "model": args.model,
                "messages": [{
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Mô tả ngắn gọn biểu đồ trong ảnh này (loại biểu đồ, tiêu đề và xu hướng chính)."},
                        {"type": "image_url", "image_url": {"url": f"data:{img1_mime};base64,{img1_b64}"}},
                    ],
                }],
                "stream": False,
            }
            status, body, dt = _http_json("POST", f"{base_url}/v1/chat/completions", hdrs, payload, args.timeout)
            text = body["choices"][0]["message"].get("content") or ""
            if not text.strip():
                raise RuntimeError(f"Empty content: {body}")
            return f"HTTP {status} in {dt:.2f}s | {len(text)} chars | Reply: {_preview(text)}"

        # 5. Two images in one request (stream)
        def t_two_images_stream():
            payload = {
                "model": args.model,
                "messages": [{
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "So sánh ngắn gọn sự khác nhau giữa 2 biểu đồ này trong tối đa 4 câu."},
                        {"type": "image_url", "image_url": {"url": f"data:{img1_mime};base64,{img1_b64}"}},
                        {"type": "image_url", "image_url": {"url": f"data:{img2_mime};base64,{img2_b64}"}},
                    ],
                }],
                "stream": True,
            }
            status, text, chunks, ttft, dt = _http_sse_chat(
                f"{base_url}/v1/chat/completions", hdrs, payload, args.timeout
            )
            if not text.strip():
                raise RuntimeError("Empty streamed multimodal response")
            ttft_s = f"{ttft:.2f}s" if ttft is not None else "n/a"
            return f"HTTP {status} | TTFT={ttft_s}, total={dt:.2f}s, chunks={chunks} | Reply: {_preview(text)}"

        check(f"4. Single image ({img1.name}, OpenAI non-stream)", t_single_image)
        check(f"5. Two images ({img1.name} + {img2.name}, OpenAI SSE stream)", t_two_images_stream)

    if args.only in ("all", "google"):
        # 6. Google native API with image
        def t_google_image():
            payload = {
                "contents": [{
                    "role": "user",
                    "parts": [
                        {"text": "Nêu tên biểu đồ và 1 nhận xét chính từ bức ảnh này trong 2 câu ngắn."},
                        {"inlineData": {"mimeType": img2_mime, "data": img2_b64}},
                    ],
                }],
            }
            url = f"{base_url}/v1beta/models/{args.model}:generateContent"
            status, body, dt = _http_json("POST", url, hdrs, payload, args.timeout)
            parts = body["candidates"][0]["content"]["parts"]
            text = " ".join(p.get("text", "") for p in parts).strip()
            if not text:
                raise RuntimeError(f"Empty Google API content: {body}")
            return f"HTTP {status} in {dt:.2f}s | {len(text)} chars | Reply: {_preview(text)}"

        check(f"6. Google native API ({img2.name}, inlineData)", t_google_image)

    passed = sum(1 for _, ok in results if ok)
    print("\n================ SUMMARY ================")
    for name, ok in results:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    print(f"Total: {passed}/{len(results)} passed")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
