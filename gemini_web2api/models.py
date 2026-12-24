"""Model definitions and mapping from Gemini frontend JS source."""

# MODE_CATEGORY enum (h3b) from Gemini Web JS:
#   0=UNSPECIFIED, 1=FAST, 2=THINKING, 3=PRO, 4=AUTO,
#   5=FAST_DYNAMIC_THINKING, 6=FLASH_LITE, 7=FLASH_PLUS, 8=ULTRA

DEFAULT_MODEL = "gemini-flash"

MODELS = {
    "gemini-flash": {
        "mode": 1, "think": 4,
        "desc": "Fast all-around model (MODE_CATEGORY_FAST)",
    },
    "gemini-3.5-flash-thinking": {
        "mode": 2, "think": 0,
        "desc": "Deep thinking mode, longest output (~20k chars)",
    },
    "gemini-3.1-pro": {
        "mode": 3, "think": 4,
        "desc": "Pro model (requires cookie for real routing)",
    },
    "gemini-3.1-pro-enhanced": {
        "mode": 3, "think": 4, "extra": {31: 2, 80: 3},
        "desc": "Pro with enhanced output (experimental)",
    },
    "gemini-auto": {
        "mode": 4, "think": 4,
        "desc": "Auto model selection",
    },
    "gemini-3.5-flash-thinking-lite": {
        "mode": 5, "think": 0,
        "desc": "Dynamic thinking with adaptive depth",
    },
    "gemini-flash-lite": {
        "mode": 6, "think": 4,
        "desc": "Lightweight fast model",
    },
    "gemini-flash-plus": {
        "mode": 7, "think": 4,
        "desc": "Flash Plus model (MODE_CATEGORY_FLASH_PLUS; may require paid account)",
    },
    "gemini-ultra": {
        "mode": 8, "think": 4,
        "desc": "Ultra model (MODE_CATEGORY_ULTRA; requires paid account for real routing)",
    },
}


def resolve_model(model_name: str, default: str = DEFAULT_MODEL):
    """Resolve model name to (name, mode_id, think_mode, error, extra_fields).

    Unknown model names fall back to default rather than erroring,
    since upstream clients may request arbitrary model identifiers.
    """
    think_override = None
    if "@think=" in model_name:
        model_name, think_str = model_name.rsplit("@think=", 1)
        try:
            think_override = int(think_str)
        except ValueError:
            return None, None, None, f"Invalid think level: {think_str}", None
    cfg = MODELS.get(model_name)
    if not cfg:
        from .gemini import log
        fallback = default if default in MODELS else DEFAULT_MODEL
        log(f"Unknown model '{model_name}', falling back to '{fallback}'")
        model_name = fallback
        cfg = MODELS[fallback]
    mode_id = cfg["mode"]
    think_mode = think_override if think_override is not None else cfg["think"]
    extra = cfg.get("extra")
    return model_name, mode_id, think_mode, None, extra
