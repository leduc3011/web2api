#!/usr/bin/env python3
"""
gemini-web2api - Gemini Web to OpenAI API proxy.

Converts Google Gemini's web interface into an OpenAI-compatible API server.
Zero authentication required. Works on any platform (Windows/macOS/Linux).
"""
import sys
import os

# Add package directory to path if running directly
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from gemini_web2api import (
    __version__,
    CONFIG,
    DEFAULT_CONFIG,
    load_config,
    find_config,
    MODELS,
    resolve_model,
    generate,
    generate_stream,
    load_cookie,
    save_cookie_file,
    rotate_1psidts,
    is_cookie_expiring,
    CookieRotator,
    start_cookie_rotator,
    stop_cookie_rotator,
    refresh_gemini_tokens,
    parse_cookie_string,
    format_cookie_string,
    extract_cookie_value,
    upload_images,
    GeminiHandler,
    ThreadedServer,
)
from gemini_web2api.gemini import (
    HAS_HTTPX,
    COOKIE_1PSID,
    COOKIE_1PSIDTS,
    COOKIE_3PSIDTS,
    log,
    sanitize_cookie,
    make_sapisidhash,
    clean_text,
    extract_response_text,
)
from gemini_web2api.multimodal import (
    detect_image_mime,
    fetch_image_bytes,
    upload_image,
)
from gemini_web2api.tools import (
    messages_to_prompt,
    parse_tool_calls,
    google_contents_to_prompt,
    parse_google_function_calls,
)
from gemini_web2api.__main__ import main

# Backwards-compatibility aliases for legacy scripts
gemini_stream_generate = generate
gemini_stream_generate_iter = generate_stream
clean_gemini_text = clean_text


if __name__ == "__main__":
    main()
