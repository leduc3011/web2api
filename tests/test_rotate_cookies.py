import json
import os
import tempfile
import time
import unittest
from unittest import mock
import urllib.error

from gemini_web2api.config import CONFIG, DEFAULT_CONFIG
from gemini_web2api.gemini import (
    COOKIE_1PSID,
    COOKIE_1PSIDTS,
    COOKIE_3PSIDTS,
    COOKIE_1PSIDCC,
    _cookie_cache,
    parse_cookie_string,
    format_cookie_string,
    extract_cookie_value,
    parse_set_cookie_headers,
    save_cookie_file,
    rotate_1psidts,
    is_cookie_expiring,
    CookieRotator,
    start_cookie_rotator,
    stop_cookie_rotator,
    generate,
    generate_stream,
)
from gemini_web2api.server import ThreadedServer, GeminiHandler
import gemini_web2api


class CookieUtilsTests(unittest.TestCase):
    def test_parse_and_format_cookie_string(self):
        cookie_str = "SSID=abc; __Secure-1PSID=psid_val; __Secure-1PSIDTS=ts_val"
        parsed = parse_cookie_string(cookie_str)
        self.assertEqual(parsed["SSID"], "abc")
        self.assertEqual(parsed["__Secure-1PSID"], "psid_val")
        self.assertEqual(parsed["__Secure-1PSIDTS"], "ts_val")

        formatted = format_cookie_string(parsed)
        self.assertIn("SSID=abc", formatted)
        self.assertIn("__Secure-1PSID=psid_val", formatted)
        self.assertIn("__Secure-1PSIDTS=ts_val", formatted)

    def test_parse_cookie_string_handles_edge_cases(self):
        self.assertEqual(parse_cookie_string(""), {})
        self.assertEqual(parse_cookie_string(None), {})
        # Cookies with '=' in value
        parsed = parse_cookie_string("token=abc=def==; other=xyz")
        self.assertEqual(parsed["token"], "abc=def==")
        self.assertEqual(parsed["other"], "xyz")

    def test_extract_cookie_value(self):
        cookie_str = "A=1; __Secure-1PSID=my_secret_psid; B=2"
        self.assertEqual(extract_cookie_value(cookie_str, "__Secure-1PSID"), "my_secret_psid")
        self.assertIsNone(extract_cookie_value(cookie_str, "NON_EXISTENT"))

    def test_parse_set_cookie_headers(self):
        headers = [
            "__Secure-1PSIDTS=new_ts_123; Domain=.google.com; Path=/; Expires=Sat, 21-Nov-2026 12:00:00 GMT; Secure; HttpOnly; Priority=HIGH",
            "__Secure-3PSIDTS=new_3ts_456; Domain=.google.com; Path=/; Secure; HttpOnly",
            "__Secure-1PSIDCC=new_cc_789; Domain=.google.com; Path=/",
            "EMPTY_VAL=; Path=/",
            "INVALID_NO_EQUALS",
            "",
            None,
        ]
        parsed = parse_set_cookie_headers(headers)
        self.assertEqual(parsed["__Secure-1PSIDTS"], "new_ts_123")
        self.assertEqual(parsed["__Secure-3PSIDTS"], "new_3ts_456")
        self.assertEqual(parsed["__Secure-1PSIDCC"], "new_cc_789")
        self.assertEqual(parsed["EMPTY_VAL"], "")
        self.assertNotIn("INVALID_NO_EQUALS", parsed)


class RotateCookiesCoreTests(unittest.TestCase):
    def setUp(self):
        self.orig_config = dict(CONFIG)
        self.orig_cache = dict(_cookie_cache)
        _cookie_cache.clear()
        _cookie_cache.update({"str": "", "sapisid": None, "mtime": 0, "base_1psid": None, "last_rotated": 0.0})
        self.temp_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        stop_cookie_rotator()
        self.temp_dir.cleanup()
        CONFIG.clear()
        CONFIG.update(self.orig_config)
        _cookie_cache.clear()
        _cookie_cache.update(self.orig_cache)

    def test_rotate_skipped_when_no_psid(self):
        CONFIG["cookie_file"] = None
        _cookie_cache["str"] = "SSID=abc; other=123"
        result = rotate_1psidts(force=True)
        self.assertIsNone(result)

    @mock.patch("gemini_web2api.gemini.HAS_HTTPX", True)
    @mock.patch("httpx.Client")
    def test_rotate_successful_with_httpx(self, mock_client_cls):
        cookie_path = os.path.join(self.temp_dir.name, "gemini-auth.json")
        initial_data = {
            "cookie": "SSID=old_ssid; __Secure-1PSID=pinned_psid_abc; __Secure-1PSIDTS=old_ts",
            "sapisid": "sap_1",
            "xsrf_token": "xsrf_init",
        }
        with open(cookie_path, "w", encoding="utf-8") as f:
            json.dump(initial_data, f)

        CONFIG["cookie_file"] = cookie_path

        mock_resp = mock.MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers.get_list.return_value = [
            "__Secure-1PSIDTS=new_fresh_ts; Domain=.google.com; Path=/; Secure; HttpOnly",
            "__Secure-3PSIDTS=new_fresh_3ts; Domain=.google.com; Path=/; Secure; HttpOnly",
            "__Secure-1PSIDCC=new_cc_val; Domain=.google.com; Path=/",
            "__Secure-1PSID=google_attempted_override; Domain=.google.com; Path=/",
        ]
        mock_client = mock.MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.post.return_value = mock_resp
        mock_client_cls.return_value = mock_client

        new_ts = rotate_1psidts(force=True)

        self.assertEqual(new_ts, "new_fresh_ts")

        # Verify pinned base __Secure-1PSID was NOT overwritten by Google
        with open(cookie_path, "r", encoding="utf-8") as f:
            saved_data = json.load(f)
        saved_cookies = parse_cookie_string(saved_data["cookie"])
        self.assertEqual(saved_cookies["__Secure-1PSID"], "pinned_psid_abc")
        self.assertEqual(saved_cookies["__Secure-1PSIDTS"], "new_fresh_ts")
        self.assertEqual(saved_cookies["__Secure-3PSIDTS"], "new_fresh_3ts")
        self.assertEqual(saved_cookies["__Secure-1PSIDCC"], "new_cc_val")
        self.assertIn("last_rotated", saved_data)
        self.assertGreater(saved_data["last_rotated"], 0)

    @mock.patch("gemini_web2api.gemini.HAS_HTTPX", False)
    @mock.patch("urllib.request.urlopen")
    def test_rotate_successful_with_urllib(self, mock_urlopen):
        cookie_path = os.path.join(self.temp_dir.name, "cookie.txt")
        with open(cookie_path, "w", encoding="utf-8") as f:
            f.write("SSID=old_ssid; __Secure-1PSID=pinned_psid_urllib; __Secure-1PSIDTS=old_ts")

        CONFIG["cookie_file"] = cookie_path

        mock_resp = mock.MagicMock()
        mock_resp.headers.get_all.return_value = [
            "__Secure-1PSIDTS=urllib_fresh_ts; Domain=.google.com; Path=/",
        ]
        mock_urlopen.return_value = mock_resp

        new_ts = rotate_1psidts(force=True)

        self.assertEqual(new_ts, "urllib_fresh_ts")

        with open(cookie_path, "r", encoding="utf-8") as f:
            content = f.read()
        saved_cookies = parse_cookie_string(content)
        self.assertEqual(saved_cookies["__Secure-1PSID"], "pinned_psid_urllib")
        self.assertEqual(saved_cookies["__Secure-1PSIDTS"], "urllib_fresh_ts")

    @mock.patch("gemini_web2api.gemini.HAS_HTTPX", True)
    @mock.patch("httpx.Client")
    def test_rotate_cooldown_within_60s(self, mock_client_cls):
        _cookie_cache["str"] = "__Secure-1PSID=base_psid; __Secure-1PSIDTS=current_ts"
        _cookie_cache["base_1psid"] = "base_psid"

        import gemini_web2api.gemini as g
        g._last_rotation_time = time.time()  # Rotated just now

        # Without force=True, it should skip calling the endpoint
        res = rotate_1psidts(force=False)
        self.assertEqual(res, "current_ts")
        mock_client_cls.assert_not_called()

        # With force=True, it executes rotation
        mock_resp = mock.MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers.get_list.return_value = ["__Secure-1PSIDTS=forced_ts; Path=/"]
        mock_client = mock.MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.post.return_value = mock_resp
        mock_client_cls.return_value = mock_client

        forced_res = rotate_1psidts(force=True)
        self.assertEqual(forced_res, "forced_ts")

    @mock.patch("gemini_web2api.gemini.HAS_HTTPX", True)
    @mock.patch("httpx.Client")
    def test_rotate_handles_401_unauthorized(self, mock_client_cls):
        _cookie_cache["str"] = "__Secure-1PSID=invalid_psid; __Secure-1PSIDTS=ts"
        _cookie_cache["base_1psid"] = "invalid_psid"

        mock_resp = mock.MagicMock()
        mock_resp.status_code = 401
        mock_client = mock.MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.post.return_value = mock_resp
        mock_client_cls.return_value = mock_client

        res = rotate_1psidts(force=True)
        self.assertIsNone(res)

    @mock.patch("gemini_web2api.gemini.HAS_HTTPX", True)
    @mock.patch("httpx.Client")
    def test_rotate_handles_network_error(self, mock_client_cls):
        _cookie_cache["str"] = "__Secure-1PSID=base_psid; __Secure-1PSIDTS=ts"
        _cookie_cache["base_1psid"] = "base_psid"

        mock_client = mock.MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.post.side_effect = RuntimeError("Connection timeout")
        mock_client_cls.return_value = mock_client

        res = rotate_1psidts(force=True)
        self.assertIsNone(res)

    @mock.patch("gemini_web2api.gemini.HAS_HTTPX", True)
    @mock.patch("httpx.Client")
    def test_rotate_response_missing_1psidts_fails_gracefully(self, mock_client_cls):
        _cookie_cache["str"] = "__Secure-1PSID=base_psid; __Secure-1PSIDTS=ts"
        _cookie_cache["base_1psid"] = "base_psid"

        import gemini_web2api.gemini as g
        g._last_rotation_time = 0.0

        mock_resp = mock.MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers.get_list.return_value = ["OTHER_COOKIE=val; Path=/"]
        mock_resp.cookies = {}
        mock_client = mock.MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.post.return_value = mock_resp
        mock_client_cls.return_value = mock_client

        res = rotate_1psidts(force=True)
        self.assertIsNone(res)
        # Verify last_rotation_time was NOT marked as rotated
        self.assertEqual(g._last_rotation_time, 0.0)

    @mock.patch("gemini_web2api.gemini.HAS_HTTPX", True)
    @mock.patch("httpx.Client")
    def test_rotate_cooldown_from_cache_timestamp(self, mock_client_cls):
        _cookie_cache["str"] = "__Secure-1PSID=base_psid; __Secure-1PSIDTS=current_ts"
        _cookie_cache["base_1psid"] = "base_psid"
        _cookie_cache["last_rotated"] = time.time() - 15  # Fresh in cache (< 60s)

        import gemini_web2api.gemini as g
        g._last_rotation_time = 0.0  # e.g. after server restart

        res = rotate_1psidts(force=False)
        self.assertEqual(res, "current_ts")
        mock_client_cls.assert_not_called()

    @mock.patch("gemini_web2api.gemini.HAS_HTTPX", True)
    @mock.patch("httpx.Client")
    def test_rotate_preserves_both_1psid_and_3psid(self, mock_client_cls):
        cookie_path = os.path.join(self.temp_dir.name, "gemini-auth.json")
        initial_data = {
            "cookie": "__Secure-1PSID=pinned_1psid; __Secure-3PSID=pinned_3psid; __Secure-1PSIDTS=old_ts",
        }
        with open(cookie_path, "w", encoding="utf-8") as f:
            json.dump(initial_data, f)
        CONFIG["cookie_file"] = cookie_path

        mock_resp = mock.MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers.get_list.return_value = [
            "__Secure-1PSIDTS=new_ts; Path=/",
            "__Secure-1PSID=bad_1; Path=/",
            "__Secure-3PSID=bad_3; Path=/",
        ]
        mock_client = mock.MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.post.return_value = mock_resp
        mock_client_cls.return_value = mock_client

        new_ts = rotate_1psidts(force=True)
        self.assertEqual(new_ts, "new_ts")

        with open(cookie_path, "r", encoding="utf-8") as f:
            saved = json.load(f)
        saved_cookies = parse_cookie_string(saved["cookie"])
        self.assertEqual(saved_cookies["__Secure-1PSID"], "pinned_1psid")
        self.assertEqual(saved_cookies["__Secure-3PSID"], "pinned_3psid")
        self.assertEqual(saved_cookies["__Secure-1PSIDTS"], "new_ts")

    @mock.patch("gemini_web2api.gemini.HAS_HTTPX", True)
    @mock.patch("httpx.Client")
    def test_rotate_syncs_rts_recovery_tokens(self, mock_client_cls):
        cookie_path = os.path.join(self.temp_dir.name, "gemini-auth.json")
        initial_data = {
            "cookie": "__Secure-1PSID=psid; __Secure-1PSIDTS=old_ts; __Secure-1PSIDRTS=old_ts; __Secure-3PSIDTS=old_3ts; __Secure-3PSIDRTS=old_3ts",
        }
        with open(cookie_path, "w", encoding="utf-8") as f:
            json.dump(initial_data, f)
        CONFIG["cookie_file"] = cookie_path

        mock_resp = mock.MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers.get_list.return_value = [
            "__Secure-1PSIDTS=rotated_ts; Path=/",
            "__Secure-3PSIDTS=rotated_3ts; Path=/",
        ]
        mock_client = mock.MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.post.return_value = mock_resp
        mock_client_cls.return_value = mock_client

        new_ts = rotate_1psidts(force=True)
        self.assertEqual(new_ts, "rotated_ts")

        with open(cookie_path, "r", encoding="utf-8") as f:
            saved = json.load(f)
        saved_cookies = parse_cookie_string(saved["cookie"])
        self.assertEqual(saved_cookies["__Secure-1PSIDTS"], "rotated_ts")
        self.assertEqual(saved_cookies["__Secure-1PSIDRTS"], "rotated_ts")
        self.assertEqual(saved_cookies["__Secure-3PSIDTS"], "rotated_3ts")
        self.assertEqual(saved_cookies["__Secure-3PSIDRTS"], "rotated_3ts")


class CookieExpirationTests(unittest.TestCase):
    def setUp(self):
        self.orig_config = dict(CONFIG)
        self.orig_cache = dict(_cookie_cache)
        _cookie_cache.clear()
        _cookie_cache.update({"str": "", "sapisid": None, "mtime": 0, "base_1psid": None, "last_rotated": 0.0})

    def tearDown(self):
        CONFIG.clear()
        CONFIG.update(self.orig_config)
        _cookie_cache.clear()
        _cookie_cache.update(self.orig_cache)

    def test_expiring_false_when_no_cookie(self):
        CONFIG["cookie_file"] = None
        _cookie_cache["str"] = ""
        self.assertFalse(is_cookie_expiring())

    def test_expiring_true_when_missing_1psidts(self):
        _cookie_cache["str"] = "__Secure-1PSID=valid_psid"
        self.assertTrue(is_cookie_expiring())

    def test_expiring_true_when_older_than_interval(self):
        _cookie_cache["str"] = "__Secure-1PSID=valid_psid; __Secure-1PSIDTS=valid_ts"
        _cookie_cache["last_rotated"] = time.time() - 3700  # > 1 hour ago
        self.assertTrue(is_cookie_expiring(max_age_sec=3600))

    def test_expiring_false_when_fresh(self):
        _cookie_cache["str"] = "__Secure-1PSID=valid_psid; __Secure-1PSIDTS=valid_ts"
        _cookie_cache["last_rotated"] = time.time() - 300   # 5 mins ago
        self.assertFalse(is_cookie_expiring(max_age_sec=3600))


class CookieRotatorThreadTests(unittest.TestCase):
    def tearDown(self):
        stop_cookie_rotator()

    @mock.patch("gemini_web2api.gemini.rotate_1psidts")
    @mock.patch("gemini_web2api.gemini.is_cookie_expiring", return_value=True)
    def test_rotator_runs_initial_and_periodic(self, mock_expiring, mock_rotate):
        # Create a rotator with tiny interval (0.05s) for fast testing
        rotator = CookieRotator(interval_sec=0.05)
        rotator.start()
        time.sleep(0.15)
        rotator.stop()
        rotator.join(timeout=1)

        self.assertFalse(rotator.is_alive())
        # Should be called at least twice (initial + periodic)
        self.assertGreaterEqual(mock_rotate.call_count, 2)


class ServerAutoRecovery401Tests(unittest.TestCase):
    def setUp(self):
        self.orig_config = dict(CONFIG)
        CONFIG["xsrf_token"] = "initial_xsrf_token"
        CONFIG["retry_attempts"] = 2
        CONFIG["retry_delay_sec"] = 0.01
        CONFIG["log_requests"] = False

    def tearDown(self):
        CONFIG.clear()
        CONFIG.update(self.orig_config)

    @mock.patch("gemini_web2api.gemini.HAS_HTTPX", False)
    @mock.patch("gemini_web2api.gemini.refresh_gemini_tokens", return_value=True)
    @mock.patch("gemini_web2api.gemini.rotate_1psidts", return_value="refreshed_ts")
    @mock.patch("urllib.request.urlopen")
    def test_generate_auto_rotates_on_401(self, mock_urlopen, mock_rotate, mock_refresh):
        # 1st attempt: 401 error
        error_resp = urllib.error.HTTPError(
            url="https://gemini.google.com/test",
            code=401,
            msg="Unauthorized",
            hdrs={},
            fp=None,
        )
        # 2nd attempt: success
        success_resp = mock.MagicMock()
        inner = [None, None, None, None, [[None, ["Answer after rotate"]]]] + [None] * 50
        payload_line = json.dumps([["wrb.fr", None, json.dumps(inner)]])
        success_resp.read.return_value = payload_line.encode("utf-8")

        mock_urlopen.side_effect = [error_resp, success_resp]

        result = generate("Hello", 1, 4)
        self.assertEqual(result, "Answer after rotate")
        mock_rotate.assert_called_once_with(force=True)
        mock_refresh.assert_called_once_with(force=True)

    @mock.patch("gemini_web2api.gemini.HAS_HTTPX", True)
    @mock.patch("gemini_web2api.gemini.refresh_gemini_tokens", return_value=True)
    @mock.patch("gemini_web2api.gemini.rotate_1psidts", return_value="refreshed_ts")
    @mock.patch("gemini_web2api.gemini._get_httpx_client")
    def test_generate_stream_auto_rotates_on_401(self, mock_get_client, mock_rotate, mock_refresh):
        # 1st attempt: 401 response
        resp_401 = mock.MagicMock()
        resp_401.status_code = 401

        # 2nd attempt: 200 stream response
        resp_200 = mock.MagicMock()
        resp_200.status_code = 200
        inner = [None, None, None, None, [[None, ["Streaming answer"]]]] + [None] * 50
        payload_line = json.dumps([["wrb.fr", None, json.dumps(inner)]])
        resp_200.iter_text.return_value = [payload_line + "\n"]

        stream_ctx_401 = mock.MagicMock()
        stream_ctx_401.__enter__.return_value = resp_401
        stream_ctx_200 = mock.MagicMock()
        stream_ctx_200.__enter__.return_value = resp_200

        mock_client = mock.MagicMock()
        mock_client.stream.side_effect = [stream_ctx_401, stream_ctx_200]
        mock_get_client.return_value = mock_client

        deltas = list(generate_stream("Stream hello", 1, 4))
        self.assertIn("Streaming answer", "".join(deltas))
        mock_rotate.assert_called_once_with(force=True)
        mock_refresh.assert_called_once_with(force=True)

    @mock.patch("gemini_web2api.gemini.HAS_HTTPX", True)
    @mock.patch("gemini_web2api.gemini.refresh_gemini_tokens", return_value=True)
    @mock.patch("gemini_web2api.gemini.rotate_1psidts")
    @mock.patch("gemini_web2api.gemini._get_httpx_client")
    def test_generate_httpx_refreshes_on_405(self, mock_get_client, mock_rotate, mock_refresh):
        resp_405 = mock.MagicMock()
        resp_405.status_code = 405

        resp_200 = mock.MagicMock()
        resp_200.status_code = 200
        inner = [None, None, None, None, [[None, ["Answer after 405 refresh"]]]] + [None] * 50
        payload_line = json.dumps([["wrb.fr", None, json.dumps(inner)]])
        resp_200.iter_lines.return_value = [payload_line]

        ctx_405 = mock.MagicMock()
        ctx_405.__enter__.return_value = resp_405
        ctx_200 = mock.MagicMock()
        ctx_200.__enter__.return_value = resp_200

        mock_client = mock.MagicMock()
        mock_client.stream.side_effect = [ctx_405, ctx_200]
        mock_get_client.return_value = mock_client

        result = generate("Hello", 1, 4)
        self.assertEqual(result, "Answer after 405 refresh")
        mock_rotate.assert_not_called()
        mock_refresh.assert_called_once_with(force=True)

    @mock.patch("gemini_web2api.gemini.HAS_HTTPX", True)
    @mock.patch("gemini_web2api.gemini._get_httpx_client")
    def test_generate_stream_buffers_split_internal_code_block(self, mock_get_client):
        def _line(text):
            inner = [None, None, None, None, [[None, [text]]]] + [None] * 50
            return json.dumps([["wrb.fr", None, json.dumps(inner)]]) + "\n"

        resp_200 = mock.MagicMock()
        resp_200.status_code = 200
        resp_200.iter_text.return_value = [
            _line("Start "),
            _line("Start ```python?code_stdout&code_event_index=0\nprint(1)"),
            _line("Start ```python?code_stdout&code_event_index=0\nprint(1)\n```\nEnd"),
        ]
        stream_ctx = mock.MagicMock()
        stream_ctx.__enter__.return_value = resp_200
        mock_client = mock.MagicMock()
        mock_client.stream.return_value = stream_ctx
        mock_get_client.return_value = mock_client

        output = "".join(generate_stream("Code test", 1, 4))
        self.assertEqual(output, "Start End")

    def test_parse_wrb_line_handles_short_completion_frame(self):
        from gemini_web2api.gemini import _parse_wrb_line

        inner = [None] * 15
        inner[14] = True
        short_line = json.dumps([["wrb.fr", None, json.dumps(inner)]])
        self.assertLess(len(short_line), 200)
        texts, is_complete = _parse_wrb_line(short_line)
        self.assertEqual(texts, [])
        self.assertTrue(is_complete)

    @mock.patch("gemini_web2api.gemini.load_cookie", return_value=("__Secure-1PSID=stale", "sap"))
    @mock.patch(
        "gemini_web2api.gemini.fetch_gemini_page_tokens",
        return_value={
            "xsrf_token": "LOGIN_PAGE_XSRF",
            "gemini_bl": "boq_identityfrontendauthuiserver_20261215.06_p1",
        },
    )
    @mock.patch("gemini_web2api.gemini.update_cookie_metadata")
    def test_refresh_tokens_rejects_identity_login_page(self, mock_update, _mock_fetch, _mock_load):
        from gemini_web2api.gemini import refresh_gemini_tokens

        CONFIG["xsrf_token"] = "original_xsrf"
        ok = refresh_gemini_tokens(force=True)
        self.assertFalse(ok)
        self.assertEqual(CONFIG["xsrf_token"], "original_xsrf")
        mock_update.assert_not_called()


class ThreadedServerLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.orig_config = dict(CONFIG)
        CONFIG["cookie_file"] = "fake-auth.json"
        CONFIG["cookie_rotate_interval_sec"] = 3600

    def tearDown(self):
        stop_cookie_rotator()
        CONFIG.clear()
        CONFIG.update(self.orig_config)

    @mock.patch("gemini_web2api.server.start_cookie_rotator")
    @mock.patch("gemini_web2api.server.stop_cookie_rotator")
    def test_threaded_server_manages_rotator(self, mock_stop, mock_start):
        mock_rot = mock.MagicMock()
        mock_start.return_value = mock_rot

        server = ThreadedServer(("127.0.0.1", 0), GeminiHandler)
        mock_start.assert_called_once()
        self.assertIs(server.rotator, mock_rot)

        server.server_close()
        mock_rot.stop.assert_called_once()
        mock_stop.assert_called_once()

    @mock.patch("gemini_web2api.server.start_cookie_rotator")
    @mock.patch("gemini_web2api.server.stop_cookie_rotator")
    def test_threaded_server_starts_rotator_with_memory_cookies(self, mock_stop, mock_start):
        CONFIG["cookie_file"] = None
        _cookie_cache["str"] = "__Secure-1PSID=mem_psid; __Secure-1PSIDTS=mem_ts"

        mock_rot = mock.MagicMock()
        mock_start.return_value = mock_rot

        server = ThreadedServer(("127.0.0.1", 0), GeminiHandler)
        mock_start.assert_called_once()
        server.server_close()


class SaveCookieFileTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_atomic_replace_cleans_up_temp_on_error(self):
        cookie_file = os.path.join(self.temp_dir.name, "auth.json")
        orig_file = CONFIG.get("cookie_file")
        CONFIG["cookie_file"] = cookie_file
        try:
            with mock.patch("os.replace", side_effect=OSError("Disk write error")):
                res = save_cookie_file("__Secure-1PSID=abc")
                self.assertFalse(res)
            # Verify no .tmp files left in temp_dir
            files = os.listdir(self.temp_dir.name)
            tmp_files = [f for f in files if ".tmp." in f]
            self.assertEqual(tmp_files, [])
        finally:
            CONFIG["cookie_file"] = orig_file

    def test_update_cookie_metadata_preserves_existing_fields(self):
        from gemini_web2api.gemini import update_cookie_metadata

        cookie_file = os.path.join(self.temp_dir.name, "auth.json")
        with open(cookie_file, "w", encoding="utf-8") as f:
            json.dump({"cookie": "__Secure-1PSID=abc", "sapisid": "sap"}, f)
        orig_file = CONFIG.get("cookie_file")
        CONFIG["cookie_file"] = cookie_file
        try:
            ok = update_cookie_metadata({"page_tokens": {"push_id": "p1"}})
            self.assertTrue(ok)
            with open(cookie_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertEqual(data["cookie"], "__Secure-1PSID=abc")
            self.assertEqual(data["sapisid"], "sap")
            self.assertEqual(data["page_tokens"], {"push_id": "p1"})
        finally:
            CONFIG["cookie_file"] = orig_file


class StandaloneFacadeTests(unittest.TestCase):
    def test_standalone_exports_match(self):
        import importlib.util
        import gemini_web2api as modular

        py_file = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "gemini_web2api.py")
        spec = importlib.util.spec_from_file_location("standalone_module", py_file)
        standalone = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(standalone)

        self.assertEqual(modular.__version__, standalone.__version__)
        self.assertIs(modular.CONFIG, standalone.CONFIG)
        self.assertIs(modular.MODELS, standalone.MODELS)
        self.assertIs(modular.generate, standalone.generate)
        self.assertIs(modular.rotate_1psidts, standalone.rotate_1psidts)
        self.assertIs(modular.ThreadedServer, standalone.ThreadedServer)
        self.assertTrue(callable(standalone.gemini_stream_generate))
        self.assertTrue(callable(standalone.gemini_stream_generate_iter))
        self.assertTrue(callable(standalone.upload_images))


class RefreshGeminiTokensTests(unittest.TestCase):
    def setUp(self):
        self.orig_config = dict(CONFIG)
        self.orig_cache = dict(gemini_web2api.gemini._cookie_cache)
        gemini_web2api.gemini._cookie_cache.update({"str": "__Secure-1PSID=psid; OSID=gemini_osid", "sapisid": "sap", "mtime": 0})
        CONFIG["cookie_file"] = None
        CONFIG["xsrf_token"] = None
        CONFIG["gemini_bl"] = "old_bl"
        CONFIG["log_requests"] = False

    def tearDown(self):
        CONFIG.clear()
        CONFIG.update(self.orig_config)
        gemini_web2api.gemini._cookie_cache.clear()
        gemini_web2api.gemini._cookie_cache.update(self.orig_cache)

    def test_sanitize_cookie_preserves_osid_and_strips_lsid(self):
        cleaned = gemini_web2api.gemini.sanitize_cookie(
            "SID=1; LSID=2; __Host-1PLSID=3; __Host-3PLSID=4; OSID=5; __Secure-OSID=6"
        )
        self.assertEqual(cleaned, "SID=1; OSID=5; __Secure-OSID=6")

    @mock.patch("urllib.request.urlopen")
    def test_refresh_skips_accounts_login_redirect(self, mock_urlopen):
        resp = mock.MagicMock()
        resp.geturl.return_value = "https://accounts.google.com/v3/signin/identifier"
        resp.headers = {}
        resp.read.return_value = b'{"SNlM0e":"login_xsrf","cfb2h":"boq_identityfrontendauthuiserver_2026"}'
        mock_urlopen.return_value = resp

        ok = gemini_web2api.refresh_gemini_tokens(force=True)
        self.assertFalse(ok)
        self.assertIsNone(CONFIG["xsrf_token"])
        self.assertEqual(CONFIG["gemini_bl"], "old_bl")

    @mock.patch("urllib.request.urlopen")
    def test_refresh_handles_missing_xsrf_without_none_subscript_error(self, mock_urlopen):
        resp = mock.MagicMock()
        resp.geturl.return_value = "https://gemini.google.com/app"
        resp.headers = {}
        resp.read.return_value = b'{"cfb2h":"boq_gemini-web-uiserver_20261216.07_p0"}'
        mock_urlopen.return_value = resp

        ok = gemini_web2api.refresh_gemini_tokens(force=True)
        self.assertTrue(ok)
        self.assertIsNone(CONFIG["xsrf_token"])
        self.assertEqual(CONFIG["gemini_bl"], "boq_gemini-web-uiserver_20261216.07_p0")


class BardErrorThrottleTests(unittest.TestCase):
    def setUp(self):
        self.orig_config = dict(CONFIG)
        CONFIG["xsrf_token"] = "xsrf_tok"
        CONFIG["retry_attempts"] = 2
        CONFIG["retry_delay_sec"] = 2
        CONFIG["log_requests"] = False

    def tearDown(self):
        CONFIG.clear()
        CONFIG.update(self.orig_config)

    def test_extract_response_text_detects_quoted_bard_error_1095(self):
        raw = ')]}\'\n\n121\n[["wrb.fr",null,null,null,null,[8,null,[["type.googleapis.com/assistant.boq.bard.application.BardErrorInfo",[1095]]]]]]'
        with self.assertRaises(gemini_web2api.GeminiThrottleError) as ctx:
            gemini_web2api.gemini.extract_response_text(raw)
        self.assertIn("1095", str(ctx.exception))

    @mock.patch("gemini_web2api.gemini.HAS_HTTPX", False)
    @mock.patch("time.sleep")
    @mock.patch("urllib.request.urlopen")
    def test_generate_retries_with_backoff_on_throttle_1095(self, mock_urlopen, mock_sleep):
        err_line = b'[["wrb.fr",null,null,null,null,[8,null,[["type.googleapis.com/assistant.boq.bard.application.BardErrorInfo",[1095]]]]]]\n'
        resp1 = mock.MagicMock()
        resp1.readline.side_effect = [err_line, b""]

        inner = [None, None, None, None, [[None, ["Recovered after throttle"]]]] + [None] * 50
        ok_line = (json.dumps([["wrb.fr", None, json.dumps(inner)]]) + "\n").encode("utf-8")
        resp2 = mock.MagicMock()
        resp2.readline.side_effect = [ok_line, b""]

        mock_urlopen.side_effect = [resp1, resp2]

        out = generate("Hello", 1, 4)
        self.assertEqual(out, "Recovered after throttle")
        mock_sleep.assert_called_once_with(5.0)


if __name__ == "__main__":
    unittest.main()
