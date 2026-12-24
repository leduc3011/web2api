"""gemini-web2api: Gemini Web to OpenAI API proxy."""

from . import networking

__version__ = "1.1.0"

from .config import CONFIG, DEFAULT_CONFIG, load_config, find_config
from .models import MODELS, resolve_model
from .gemini import (
    GeminiThrottleError,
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
)
from .multimodal import upload_images
from .server import GeminiHandler, ThreadedServer

__all__ = [
    "__version__",
    "CONFIG",
    "DEFAULT_CONFIG",
    "load_config",
    "find_config",
    "MODELS",
    "resolve_model",
    "GeminiThrottleError",
    "generate",
    "generate_stream",
    "load_cookie",
    "save_cookie_file",
    "rotate_1psidts",
    "is_cookie_expiring",
    "CookieRotator",
    "start_cookie_rotator",
    "stop_cookie_rotator",
    "refresh_gemini_tokens",
    "parse_cookie_string",
    "format_cookie_string",
    "extract_cookie_value",
    "upload_images",
    "GeminiHandler",
    "ThreadedServer",
]
