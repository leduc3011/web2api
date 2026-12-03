#!/usr/bin/env python3
"""Benchmark latency and response speed for 5 DeepChart images.

Measures:
1. In-memory optimization & Base64 encode/decode latency
2. Image size reduction ratio
3. Scotty Resumable Upload latency (Handshake + Binary transfer)
4. Gemini multimodal inference latency (StreamGenerate with image)
5. Total end-to-end response time
"""
import base64
import concurrent.futures
import json
import os
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT_DIR))

from gemini_web2api.config import CONFIG
# Ensure cookie_file resolves properly
auth_path = ROOT_DIR / "gemini-auth.json"
if auth_path.exists():
    CONFIG["cookie_file"] = str(auth_path)

from gemini_web2api.multimodal import (
    optimize_image_for_upload,
    upload_image,
    detect_image_mime,
    _cached_page_tokens,
    _get_page_tokens,
)
from gemini_web2api.gemini import generate, refresh_gemini_tokens
from gemini_web2api.models import resolve_model


def select_5_images():
    repo = Path(r"c:\Users\leemi\Downloads\DeepChart")
    images = [
        ("Finance 1 (Line Chart)", repo / "references" / "finance" / "1" / "chart.png"),
        ("Finance 10 (Multi-Metric)", repo / "references" / "finance" / "10" / "chart.png"),
        ("Academic 1 (Bar + SEM)", repo / "references" / "academic" / "1" / "chart.png"),
        ("Academic 12 (Dense High-Res)", repo / "references" / "academic" / "12" / "chart.png"),
        ("Research Report 1 (Ecosystem)", repo / "references" / "research_report" / "book-of-scouting-reports-2025-fintech-100__query-01" / "chart.png"),
    ]
    return [(label, p) for label, p in images if p.exists()]


MAX_ALLOWED_TIME_PER_IMAGE_SEC = 300  # Strict 5-minute limit per image


def process_single_image(idx: int, label: str, img_path: Path) -> dict:
    print(f"--- [Ảnh {idx}/5] {label} ---")
    raw_bytes = img_path.read_bytes()
    raw_size_kb = len(raw_bytes) / 1024

    # 1. Base64 encode
    t0 = time.time()
    b64_str = base64.b64encode(raw_bytes).decode("ascii")
    t_b64 = (time.time() - t0) * 1000

    # 2. In-memory image validation/optimization
    t0 = time.time()
    opt_bytes, opt_mime = optimize_image_for_upload(raw_bytes)
    t_opt = (time.time() - t0) * 1000
    opt_size_kb = len(opt_bytes) / 1024
    compression_ratio = (1 - (len(opt_bytes) / len(raw_bytes))) * 100

    print(f"  • Dung lượng gốc     : {raw_size_kb:.1f} KB (Base64 encode: {t_b64:.2f}ms)")
    print(f"  • Sau tối ưu/nén     : {opt_size_kb:.1f} KB ({opt_mime}) | Giảm: {compression_ratio:.1f}% | Xử lý: {t_opt:.2f}ms")

    # 3. Scotty Resumable Upload
    t0 = time.time()
    file_ref = None
    upload_err = None
    try:
        file_ref = upload_image(opt_bytes, f"chart_{idx}.png", opt_mime)
        t_upload = time.time() - t0
        print(f"  • Scotty Upload      : ✅ Thành công trong {t_upload:.2f}s -> {file_ref[:35]}...")
    except Exception as e:
        t_upload = time.time() - t0
        upload_err = str(e)
        print(f"  • Scotty Upload      : ❌ Lỗi ({t_upload:.2f}s): {e}")

    # 4. Multimodal inference via Gemini
    t_infer = 0.0
    infer_err = None
    answer_preview = ""
    if file_ref:
        t0 = time.time()
        try:
            prompt = "Briefly describe what this chart visualizes in 1 concise sentence."
            model_name, model_id, think_mode, err, extra_fields = resolve_model("gemini-3.6-flash")
            text = generate(prompt, model_id, think_mode, file_refs=[file_ref], extra_fields=extra_fields)
            t_infer = time.time() - t0
            answer_preview = text.strip().replace("\n", " ")[:90] + "..."
            print(f"  • Gemini Inference   : ✅ Hoàn tất trong {t_infer:.2f}s")
            print(f"    Phản hồi: \"{answer_preview}\"")
        except Exception as e:
            t_infer = time.time() - t0
            infer_err = str(e)
            print(f"  • Gemini Inference   : ❌ Lỗi ({t_infer:.2f}s): {e}")

    total_time = (t_b64 / 1000) + (t_opt / 1000) + t_upload + t_infer
    print(f"  ⏱️ TỔNG THỜI GIAN   : {total_time:.2f}s\n")

    return {
        "label": label,
        "raw_kb": raw_size_kb,
        "opt_kb": opt_size_kb,
        "ratio": compression_ratio,
        "t_opt_ms": t_opt,
        "t_upload_s": t_upload,
        "t_infer_s": t_infer,
        "total_s": total_time,
        "status": "OK" if (file_ref and not infer_err and answer_preview) else ("Upload Failed" if not file_ref else "Infer Failed"),
        "preview": answer_preview,
    }


def run_benchmark():
    sys.stdout.reconfigure(line_buffering=True)
    images = select_5_images()
    print("=" * 85)
    print(f"📊 KIỂM TRA TỐC ĐỘ PHẢN HỒI VỚI 5 ẢNH DEEPCHART TRÊN GEMINI-WEB2API")
    print("=" * 85)
    print(f"Số lượng mẫu kiểm tra: {len(images)} ảnh đại diện đa miền (Finance, Academic, Ecosystem)")
    print(f"Giới hạn thời gian nghiêm ngặt: {MAX_ALLOWED_TIME_PER_IMAGE_SEC}s (5 phút) / ảnh\n")

    results = []

    # Kiểm tra nạp token ban đầu
    t_tok_start = time.time()
    try:
        tokens = _cached_page_tokens()
        tok_time = time.time() - t_tok_start
        has_tokens = bool(tokens and "push_id" in tokens)
    except Exception as e:
        tok_time = time.time() - t_tok_start
        has_tokens = False

    print(f"🔑 Khởi tạo session token ban đầu: {tok_time:.2f}s | Trạng thái: {'Sẵn sàng' if has_tokens else 'Dùng session cache'}\n")

    for idx, (label, img_path) in enumerate(images, 1):
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(process_single_image, idx, label, img_path)
            try:
                res = future.result(timeout=MAX_ALLOWED_TIME_PER_IMAGE_SEC)
            except concurrent.futures.TimeoutError:
                print(f"  🚨 VI PHẠM THỜI GIAN: Ảnh {idx} ({label}) vượt quá {MAX_ALLOWED_TIME_PER_IMAGE_SEC}s (5 phút)! Dừng kiểm thử ngay lập tức.")
                sys.exit(1)

        if res["total_s"] > MAX_ALLOWED_TIME_PER_IMAGE_SEC:
            print(f"  🚨 VI PHẠM THỜI GIAN: Tổng thời gian ảnh {idx} ({res['total_s']:.2f}s) vượt quá {MAX_ALLOWED_TIME_PER_IMAGE_SEC}s! Dừng ngay.")
            sys.exit(1)

        results.append(res)

    # In bảng tổng kết
    print("=" * 85)
    print("📋 BẢNG TỔNG KẾT TỐC ĐỘ PHẢN HỒI (BENCHMARK SUMMARY)")
    print("=" * 85)
    header = f"{'Tên mẫu ảnh':30} | {'Gốc (KB)':8} | {'Nén (KB)':8} | {'Upload':8} | {'Suy luận':8} | {'Tổng cộng':9} | {'Trạng thái'}"
    print(header)
    print("-" * len(header))
    for r in results:
        print(f"{r['label']:30} | {r['raw_kb']:8.1f} | {r['opt_kb']:8.1f} | {r['t_upload_s']:7.2f}s | {r['t_infer_s']:7.2f}s | {r['total_s']:8.2f}s | {r['status']}")
    print("=" * 85)


if __name__ == "__main__":
    run_benchmark()
