"""Configuration management."""
import json
import os

DEFAULT_CONFIG = {
    "port": 8081,
    "host": "0.0.0.0",
    "retry_attempts": 3,
    "retry_delay_sec": 2,
    "request_timeout_sec": 180,
    "gemini_bl": "boq_assistant-bard-web-server_20260716.08_p0",
    "auth_user": None,
    "xsrf_token": None,
    "default_model": "gemini-flash",
    "log_requests": True,
    "cookie_file": None,
    "cookie_rotate_interval_sec": 3600,
    "proxy": None,
    "api_keys": [],
    "temporary_chats": False,
}

CONFIG = dict(DEFAULT_CONFIG)


def load_config(path: str = None):
    """Load config from JSON file and sync cookie file if present."""
    if path and os.path.exists(path):
        config_dir = os.path.dirname(os.path.abspath(path))
        with open(path, "r", encoding="utf-8") as f:
            CONFIG.update(json.load(f))
        if CONFIG.get("cookie_file") and not os.path.isabs(CONFIG["cookie_file"]):
            CONFIG["cookie_file"] = os.path.join(config_dir, CONFIG["cookie_file"])
    # Auto-load latest tokens from cookie_file if exists
    cfile = CONFIG.get("cookie_file")
    if cfile and os.path.exists(cfile):
        try:
            with open(cfile, "r", encoding="utf-8") as f:
                cdata = json.load(f)
            if isinstance(cdata, dict):
                if cdata.get("xsrf_token"):
                    CONFIG["xsrf_token"] = cdata["xsrf_token"]
                if cdata.get("gemini_bl"):
                    CONFIG["gemini_bl"] = cdata["gemini_bl"]
                if cdata.get("auth_user") is not None:
                    CONFIG["auth_user"] = cdata["auth_user"]
        except Exception:
            pass
    return CONFIG


def find_config():
    """Search for config file in standard locations."""
    for p in ["./config.json", os.path.expanduser("~/.config/gemini-web2api/config.json")]:
        if os.path.exists(p):
            return p
    return None
