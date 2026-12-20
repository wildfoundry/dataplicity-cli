from __future__ import annotations

import asyncio
import base64
import json
import time
import unittest
from unittest.mock import Mock

import requests

from dataplicity_cli.api import ApiClient, ApiResponse
from dataplicity_cli.client_identity import identity_headers
from dataplicity_cli.config import Config, RefreshTicket


class _FakeResponse:
    def __init__(self, status_code: int, payload=None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


def _unsigned_jwt(payload: dict) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode("ascii")
    body = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("ascii")).rstrip(b"=").decode("ascii")
    return f"{header}.{body}.sig"


class ApiClientFullTest(unittest.TestCase):
    def test_retry_after_only_accepts_bounded_delta_seconds_on_429(self):
        client = ApiClient(Config(base_url="https://example.test"))
        for status, value, expected in ((429, " 60 ", 60), (429, "1", 1), (429, "", None),
                                        (429, "0", None), (429, "61", None), (429, "-1", None),
                                        (429, "9" * 5000, None), (503, "10", None)):
            response = _FakeResponse(status)
            response.headers = {"Retry-After": value}
            client.session.request = Mock(return_value=response)
            self.assertEqual(client.get("/x").retry_after, expected)
            client.session.request.assert_called_once()

    def test_build_url_supports_absolute_and_relative(self) -> None:
        client = ApiClient(Config(base_url="https://example.test/"))
        self.assertEqual(client._build_url("/v1/status"), "https://example.test/v1/status")
        self.assertEqual(client._build_url("https://example.test/x"), "https://example.test/x")
        with self.assertRaises(ValueError):
            client._build_url("https://other.test/x")

    def test_auth_headers_for_jwt_api_key_and_none(self) -> None:
        jwt_client = ApiClient(Config(auth_method="jwt", access_token="tok"))
        key_client = ApiClient(Config(auth_method="api_key", api_key="key"))
        none_client = ApiClient(Config())
        self.assertEqual(jwt_client._auth_headers(), {"Authorization": "Bearer tok"})
        self.assertEqual(key_client._auth_headers(), {"Authorization": "ApiKey key"})
        self.assertEqual(none_client._auth_headers(), {})

    def test_extract_error_message_prefers_detail_and_non_field_errors(self) -> None:
        resp_detail = _FakeResponse(400, {"detail": "bad detail"}, text="fallback")
        resp_nfe = _FakeResponse(400, {"non_field_errors": ["first"]}, text="fallback")
        resp_text = _FakeResponse(500, ValueError("json"), text="plain text")
        self.assertEqual(ApiClient._extract_error_message(resp_detail), "bad detail")
        self.assertEqual(ApiClient._extract_error_message(resp_nfe), "first")
        self.assertEqual(ApiClient._extract_error_message(resp_text), "plain text")

    def test_invalid_token_message_detection(self) -> None:
        self.assertTrue(ApiClient._looks_like_invalid_token_message("Given token not valid for any token type"))
        self.assertFalse(ApiClient._looks_like_invalid_token_message("different error"))
        self.assertFalse(ApiClient._looks_like_invalid_token_message(""))

    def test_response_invalid_jwt_requires_auth_status_codes(self) -> None:
        valid_status = _FakeResponse(401, {"detail": "token has expired"})
        wrong_status = _FakeResponse(404, {"detail": "token has expired"})
        self.assertTrue(ApiClient(Config())._response_indicates_invalid_jwt(valid_status))
        self.assertFalse(ApiClient(Config())._response_indicates_invalid_jwt(wrong_status))

    def test_invalidate_session_clears_tokens_even_if_callback_errors(self) -> None:
        cfg = Config(auth_method="jwt", access_token="a", refresh_token="r")
        client = ApiClient(cfg, on_token_update=lambda: (_ for _ in ()).throw(RuntimeError("boom")))
        client._invalidate_jwt_session()
        self.assertIsNone(cfg.auth_method)
        self.assertIsNone(cfg.access_token)
        self.assertIsNone(cfg.refresh_token)

    def test_refresh_access_token_paths(self) -> None:
        cfg = Config(base_url="https://example.test", auth_method="jwt", refresh_token="ref")
        update = Mock()
        client = ApiClient(cfg, on_token_update=update)

        client.session.post = Mock(side_effect=requests.RequestException("network"))
        self.assertFalse(client._refresh_access_token())

        cfg = Config(base_url="https://example.test", auth_method="jwt", access_token="a", refresh_token="ref")
        client = ApiClient(cfg, on_token_update=update)
        client.session.post = Mock(return_value=_FakeResponse(401, {"detail": "Token is invalid or expired"}))
        self.assertFalse(client._refresh_access_token())
        self.assertIsNone(cfg.auth_method)

        cfg = Config(base_url="https://example.test", auth_method="jwt", refresh_token="ref")
        client = ApiClient(cfg, on_token_update=update)
        client.session.post = Mock(return_value=_FakeResponse(200, ValueError("no json")))
        self.assertFalse(client._refresh_access_token())

        cfg = Config(base_url="https://example.test", auth_method="jwt", refresh_token="ref")
        client = ApiClient(cfg, on_token_update=update)
        client.session.post = Mock(return_value=_FakeResponse(200, {"refresh": "r2"}))
        self.assertFalse(client._refresh_access_token())

        cfg = Config(base_url="https://example.test", auth_method="jwt", refresh_token="ref")
        update_ok = Mock()
        client = ApiClient(cfg, on_token_update=update_ok)
        client.session.post = Mock(return_value=_FakeResponse(200, {"access": "a2", "refresh": "r2"}))
        self.assertTrue(client._refresh_access_token())
        self.assertEqual(cfg.access_token, "a2")
        self.assertEqual(cfg.refresh_token, "r2")
        self.assertEqual(cfg.auth_method, "jwt")
        update_ok.assert_called_once()

    def test_refresh_success_ignores_callback_exception(self) -> None:
        cfg = Config(base_url="https://example.test", auth_method="jwt", refresh_token="ref")
        client = ApiClient(cfg, on_token_update=lambda: (_ for _ in ()).throw(RuntimeError("boom")))
        client.session.post = Mock(return_value=_FakeResponse(200, {"access": "new-token"}))
        self.assertTrue(client._refresh_access_token())
        self.assertEqual(cfg.access_token, "new-token")

    def test_refresh_session_only_when_jwt(self) -> None:
        client = ApiClient(Config(auth_method="api_key", api_key="key"))
        self.assertFalse(client.refresh_session())

    def test_jwt_expiry_parsing(self) -> None:
        for payload in ([], None, True, "payload", {"exp": float("inf")}, {"exp": 10 ** 400}):
            with self.subTest(payload=payload):
                self.assertIsNone(ApiClient._jwt_expiry(_unsigned_jwt(payload)))
        self.assertIsNone(ApiClient._jwt_expiry(None))
        self.assertIsNone(ApiClient._jwt_expiry("not-a-jwt"))
        self.assertIsNone(ApiClient._jwt_expiry("a.!!!.b"))
        self.assertIsNone(ApiClient._jwt_expiry(_unsigned_jwt({"exp": True})))
        self.assertIsNone(ApiClient._jwt_expiry(_unsigned_jwt({"exp": "soon"})))
        self.assertEqual(ApiClient._jwt_expiry(_unsigned_jwt({"exp": 123})), 123.0)

    def test_ensure_fresh_access_token_refreshes_near_expiry(self) -> None:
        soon = _unsigned_jwt({"exp": int(time.time()) + 15})
        fresh = _unsigned_jwt({"exp": int(time.time()) + 3600})
        cfg = Config(base_url="https://example.test", auth_method="jwt", access_token=soon, refresh_token="ref")
        client = ApiClient(cfg)
        client.session.post = Mock(return_value=_FakeResponse(200, {"access": fresh, "refresh": "ref2"}))
        self.assertTrue(client.ensure_fresh_access_token(skew_seconds=60))
        self.assertEqual(cfg.access_token, fresh)
        self.assertEqual(cfg.refresh_token, "ref2")

        cfg.access_token = fresh
        client.session.post.reset_mock()
        self.assertTrue(client.ensure_fresh_access_token(skew_seconds=60))
        client.session.post.assert_not_called()

        self.assertFalse(ApiClient(Config(auth_method="api_key", api_key="k")).ensure_fresh_access_token())
        self.assertFalse(
            ApiClient(Config(auth_method="jwt", access_token="opaque", refresh_token="ref")).ensure_fresh_access_token()
        )

    def test_refresh_reloads_rotated_token_from_disk(self) -> None:
        cfg = Config(base_url="https://example.test", auth_method="jwt", access_token="old", refresh_token="stale")
        reloaded = {"refresh": "rotated", "access": "new"}

        def reload() -> None:
            cfg.commit_rotation(RefreshTicket(cfg.capture_owner(), cfg.access_token, "stale", "00000000-0000-4000-8000-000000000001"), cfg.access_token, reloaded["refresh"])

        client = ApiClient(cfg, on_config_reload=reload)
        client.session.post = Mock(
            side_effect=[
                _FakeResponse(401, {"detail": "Token is invalid or expired"}),
                _FakeResponse(200, {"access": "new", "refresh": "rotated"}),
            ]
        )
        self.assertTrue(client._refresh_access_token())
        self.assertEqual(cfg.access_token, "new")
        self.assertEqual(cfg.refresh_token, "rotated")
        self.assertEqual(client.session.post.call_count, 2)

    def test_reload_tokens_handles_errors_and_noop(self) -> None:
        cfg = Config(auth_method="jwt", access_token="a", refresh_token="r")
        client = ApiClient(cfg)
        self.assertFalse(client._reload_tokens())
        client = ApiClient(cfg, on_config_reload=lambda: (_ for _ in ()).throw(RuntimeError("boom")))
        self.assertFalse(client._reload_tokens())
        client = ApiClient(cfg, on_config_reload=lambda: None)
        self.assertFalse(client._reload_tokens())

    def test_maintain_fresh_access_token_loop(self) -> None:
        async def run() -> None:
            cfg = Config(auth_method="jwt", access_token="a", refresh_token="r")
            client = ApiClient(cfg)
            refreshed = asyncio.Event()

            def mark_refreshed(*, skew_seconds: float = 60.0) -> bool:
                _ = skew_seconds
                refreshed.set()
                return True

            client.ensure_fresh_access_token = mark_refreshed  # type: ignore[method-assign]
            # maintain_fresh_access_token clamps the interval to at least 1s.
            task = asyncio.create_task(client.maintain_fresh_access_token(interval_seconds=1.0))
            await asyncio.wait_for(refreshed.wait(), timeout=2.5)
            task.cancel()
            results = await asyncio.gather(task, return_exceptions=True)
            self.assertTrue(results and isinstance(results[0], asyncio.CancelledError))

        asyncio.run(run())

    def test_request_proactively_refreshes_near_expiry(self) -> None:
        soon = _unsigned_jwt({"exp": int(time.time()) + 10})
        fresh = _unsigned_jwt({"exp": int(time.time()) + 3600})
        cfg = Config(base_url="https://example.test", auth_method="jwt", access_token=soon, refresh_token="ref")
        client = ApiClient(cfg)
        client.session.post = Mock(return_value=_FakeResponse(200, {"access": fresh}))
        client.session.request = Mock(return_value=_FakeResponse(200, {"ok": True}, text='{"ok":true}'))
        resp = client.get("/x")
        self.assertTrue(resp.ok)
        self.assertEqual(cfg.access_token, fresh)
        auth = client.session.request.call_args.kwargs["headers"]["Authorization"]
        self.assertEqual(auth, f"Bearer {fresh}")

    def test_request_exception_returns_failed_response(self) -> None:
        client = ApiClient(Config(base_url="https://example.test"))
        client.session.request = Mock(side_effect=requests.RequestException("timeout"))
        resp = client.get("/status")
        self.assertEqual(resp, ApiResponse(False, 0, None, "The API request failed. Check your connection or sign in again."))

    def test_request_retries_once_after_refresh_success(self) -> None:
        cfg = Config(base_url="https://example.test", auth_method="jwt", access_token="old", refresh_token="ref")
        client = ApiClient(cfg)
        first = _FakeResponse(401, {"detail": "Token has expired"}, text="unauthorized")
        second = _FakeResponse(200, {"ok": True}, text='{"ok": true}')
        client.session.request = Mock(side_effect=[first, second])
        client.session.post = Mock(return_value=_FakeResponse(200, {"access": "renewed", "refresh": "rotated"}))

        resp = client.request("GET", "/x")
        self.assertTrue(resp.ok)
        self.assertEqual(resp.status_code, 200)
        client.session.post.assert_called_once()
        self.assertEqual(client.session.request.call_count, 2)

    def test_request_handles_error_text_fallback_and_invalidation(self) -> None:
        cfg = Config(base_url="https://example.test", auth_method="jwt", access_token="old")
        client = ApiClient(cfg)
        client._refresh_access_token = Mock(return_value=False)  # type: ignore[assignment]
        client.session.request = Mock(return_value=_FakeResponse(403, {"detail": "invalid token"}, text=""))
        resp = client.post("/x", json_data={"a": 1})
        self.assertFalse(resp.ok)
        self.assertEqual(resp.text, "HTTP 403")
        self.assertIsNone(cfg.auth_method)

    def test_request_merges_extra_headers(self) -> None:
        cfg = Config(base_url="https://example.test")
        client = ApiClient(cfg)
        response = _FakeResponse(200, {"ok": True}, text='{"ok":true}')
        client.session.request = Mock(return_value=response)
        client.request("GET", "/x", headers={"X-Test": "1"})
        called_headers = client.session.request.call_args.kwargs["headers"]
        self.assertEqual(called_headers["Accept"], "application/json")
        self.assertEqual(called_headers["X-Test"], "1")
        expected = identity_headers()
        self.assertEqual(called_headers["User-Agent"], expected["User-Agent"])
        self.assertEqual(called_headers["X-Client-App"], expected["X-Client-App"])
        self.assertEqual(called_headers["X-Client-Platform"], expected["X-Client-Platform"])
        self.assertEqual(called_headers["X-Client-Version"], expected["X-Client-Version"])

    def test_session_and_requests_include_install_id(self) -> None:
        cfg = Config(base_url="https://example.test", install_id="install-id-1234")
        client = ApiClient(cfg)
        self.assertEqual(client.session.headers["X-Install-Id"], "install-id-1234")
        self.assertEqual(client.session.headers["X-Client-App"], "dataplicity-cli")
        response = _FakeResponse(200, {"ok": True}, text='{"ok":true}')
        client.session.request = Mock(return_value=response)
        client.get("/x")
        called_headers = client.session.request.call_args.kwargs["headers"]
        self.assertEqual(called_headers["X-Install-Id"], "install-id-1234")


if __name__ == "__main__":
    unittest.main()


def test_request_timeout_is_distinct_and_redacted():
    client = ApiClient(Config(base_url="https://example.test"))
    client.session.request = Mock(side_effect=requests.Timeout("private endpoint and parameters"))
    result = client.get("/status")
    assert result == ApiResponse(False, 0, None, "The API request timed out.")
