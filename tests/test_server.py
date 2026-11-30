"""Tests for mcp_redmine.server. Run with: make tests-run"""
import os

# Server module reads config from environment at import time
os.environ.setdefault("REDMINE_URL", "https://redmine.example.org")
os.environ.setdefault("REDMINE_API_KEY", "test-api-key-123")

import pytest

from mcp_redmine import server


class FakeResponse:
    def __init__(self, status_code=200, json_body=None, content=b""):
        self.status_code = status_code
        self._json_body = json_body
        self.content = content if not json_body else b"x"

    def raise_for_status(self):
        pass

    def json(self):
        if self._json_body is None:
            raise ValueError("no json")
        return self._json_body


@pytest.fixture
def capture_requests(monkeypatch):
    """Capture outgoing requests instead of hitting the network."""
    calls = []

    def fake_request(method, url, **kwargs):
        calls.append({"method": method, "url": url, **kwargs})
        return FakeResponse(json_body={"ok": True})

    monkeypatch.setattr(server._http_client, "request", fake_request)
    return calls


# Security: model-controlled `path` must never escape REDMINE_URL (issue #44)

def test_normal_path_stays_on_redmine(capture_requests):
    result = server.request("issues.json")
    assert result["status_code"] == 200
    assert capture_requests[0]["url"] == "https://redmine.example.org/issues.json"


def test_leading_slash_path_stays_on_redmine(capture_requests):
    server.request("/issues.json")
    assert capture_requests[0]["url"] == "https://redmine.example.org/issues.json"


@pytest.mark.parametrize("path", [
    "https://attacker.example/collect",
    "http://attacker.example/collect",
    "https://redmine.example.org.attacker.example/collect",
    "ftp://attacker.example/collect",
])
def test_escaping_paths_are_refused(capture_requests, path):
    result = server.request(path)
    assert result["status_code"] == 0
    assert "escapes REDMINE_URL" in result["error"]
    assert capture_requests == []  # nothing left the building


@pytest.mark.parametrize("path", [
    "//attacker.example/collect",  # neutralized by lstrip('/')
    "../../../collect",  # dot segments resolved by urljoin, can't climb above the host
    "/../collect",
])
def test_tricky_paths_stay_on_redmine_host(capture_requests, path):
    server.request(path)
    assert len(capture_requests) == 1
    assert capture_requests[0]["url"].startswith("https://redmine.example.org/")


def test_api_key_only_sent_to_redmine(capture_requests):
    server.request("issues.json")
    assert capture_requests[0]["headers"]["X-Redmine-API-Key"] == "test-api-key-123"


# Read-only mode (REDMINE_READ_ONLY)

def test_read_only_blocks_writes(capture_requests, monkeypatch):
    monkeypatch.setattr(server, "REDMINE_READ_ONLY", True)
    for method in ["post", "put", "PATCH", "delete"]:
        result = server.request("issues.json", method=method)
        assert result["status_code"] == 0
        assert "REDMINE_READ_ONLY" in result["error"]
    assert capture_requests == []


def test_read_only_allows_get(capture_requests, monkeypatch):
    monkeypatch.setattr(server, "REDMINE_READ_ONLY", True)
    result = server.request("issues.json", method="get")
    assert result["status_code"] == 200
    assert len(capture_requests) == 1


def test_writes_allowed_by_default(capture_requests):
    result = server.request("issues.json", method="post", data={"issue": {}})
    assert result["status_code"] == 200


# Tool plumbing

def test_redmine_request_tool_wraps_insecure_content(capture_requests):
    result = server.redmine_request("issues.json")
    assert "<insecure-content-" in result
    assert "status_code: 200" in result


def test_paths_list_returns_spec_paths():
    result = server.format_response(list(server.SPEC["paths"].keys()))
    assert "/issues.json" in result


def test_attachment_image_rejects_non_image(monkeypatch):
    def fake_request(path, method="get", **kwargs):
        return {"status_code": 200, "error": "",
                "body": {"attachment": {"content_type": "application/pdf", "filename": "a.pdf", "filesize": 10}}}

    monkeypatch.setattr(server, "request", fake_request)
    result = server.redmine_attachment_image(1)
    assert isinstance(result, str) and "not an image" in result


def test_attachment_image_rejects_oversize(monkeypatch):
    def fake_request(path, method="get", **kwargs):
        return {"status_code": 200, "error": "",
                "body": {"attachment": {"content_type": "image/png", "filename": "a.png",
                                        "filesize": server.ATTACHMENT_IMAGE_MAX_BYTES + 1}}}

    monkeypatch.setattr(server, "request", fake_request)
    result = server.redmine_attachment_image(1)
    assert isinstance(result, str) and "too large" in result


def test_attachment_image_returns_image(monkeypatch):
    png_bytes = b"\x89PNG\r\n\x1a\nfakepngdata"

    def fake_request(path, method="get", **kwargs):
        if path.endswith(".json"):
            return {"status_code": 200, "error": "",
                    "body": {"attachment": {"content_type": "image/png", "filename": "a.png", "filesize": 20}}}
        return {"status_code": 200, "error": "", "body": png_bytes}

    monkeypatch.setattr(server, "request", fake_request)
    result = server.redmine_attachment_image(1)
    assert isinstance(result, server.Image)


# Raw downloads (#46): attachments whose content is valid JSON must be saved byte-exact

JSON_BYTES = b'{"info": {"name": "collection"}, "item": []}'


def test_request_raw_returns_bytes_for_json_content(monkeypatch):
    def fake_request(method, url, **kwargs):
        response = FakeResponse(json_body={"info": {"name": "collection"}, "item": []})
        response.content = JSON_BYTES
        return response

    monkeypatch.setattr(server._http_client, "request", fake_request)
    assert server.request("attachments/download/1/collection.json", raw=True)["body"] == JSON_BYTES
    # without raw, the same response is parsed (existing behaviour for API calls)
    assert isinstance(server.request("some.json")["body"], dict)


def test_redmine_download_saves_json_attachment(monkeypatch, tmp_path):
    monkeypatch.setattr(server, "REDMINE_ALLOWED_DIRECTORIES", [tmp_path])

    def fake_request(path, method="get", **kwargs):
        if path.endswith(".json") and not kwargs.get("raw"):
            return {"status_code": 200, "error": "",
                    "body": {"attachment": {"filename": "collection.json"}}}
        assert kwargs.get("raw") is True
        return {"status_code": 200, "error": "", "body": JSON_BYTES}

    monkeypatch.setattr(server, "request", fake_request)
    result = server.redmine_download(1, str(tmp_path / "out.json"))
    assert "saved_to" in result and "error: ''" in result
    assert (tmp_path / "out.json").read_bytes() == JSON_BYTES


# Credential redaction (#50, thanks @nick411077)

def test_api_key_fields_in_responses_are_redacted():
    out = server.format_response(
        {"user": {"login": "admin", "api_key": "sekrit-abc", "mail": "a@b.c"},
         "memberships": [{"apiKey": "sekrit-too"}]})
    assert "sekrit-abc" not in out and "sekrit-too" not in out
    assert out.count("[REDACTED]") == 2
    assert "admin" in out  # everything else untouched


def test_configured_key_is_scrubbed_from_any_text():
    out = server.format_response({"note": "the key is test-api-key-123, do not tell"})
    assert "test-api-key-123" not in out
    assert "[REDACTED]" in out


def test_error_strings_are_scrubbed_too():
    out = server.format_response(
        {"status_code": 0, "body": None, "error": "boom: header test-api-key-123 rejected"})
    assert "test-api-key-123" not in out


def test_redaction_survives_empty_configured_key(monkeypatch):
    monkeypatch.setattr(server, "REDMINE_API_KEY", "")
    out = server.format_response({"user": {"api_key": "sekrit"}})
    assert "sekrit" not in out  # field redaction does not depend on the env key


# Per-connection API key via X-Redmine-API-Key header (#49)

class FakeCtx:
    def __init__(self, headers):
        self.headers = headers


def test_header_key_wins_over_env(capture_requests):
    server.request("issues.json", ctx=FakeCtx({"x-redmine-api-key": "per-user-key"}))
    assert capture_requests[0]["headers"]["X-Redmine-API-Key"] == "per-user-key"


def test_env_key_is_the_fallback(capture_requests):
    for ctx in [None, FakeCtx(None), FakeCtx({})]:
        server.request("issues.json", ctx=ctx)
    assert all(c["headers"]["X-Redmine-API-Key"] == "test-api-key-123" for c in capture_requests)


def test_no_key_at_all_is_a_clear_error(capture_requests, monkeypatch):
    monkeypatch.setattr(server, "REDMINE_API_KEY", "")
    result = server.request("issues.json", ctx=None)
    assert result["status_code"] == 0
    assert "X-Redmine-API-Key" in result["error"]
    assert capture_requests == []  # nothing sent without a key


# Unknown tool arguments are rejected instead of silently dropped (#52)

def _call(tool, args):
    import anyio
    from mcp.client import Client

    async def go():
        async with Client(server.mcp) as client:
            return await client.call_tool(tool, args)
    return anyio.run(go)


def test_misspelled_argument_is_rejected(capture_requests):
    result = _call("redmine_request", {"path": "/issues/1.json", "method": "put", "body": {"issue": {}}})
    assert result.is_error
    assert "body" in result.content[0].text
    assert capture_requests == []  # nothing was sent


def test_schema_forbids_additional_properties():
    import anyio
    from mcp.client import Client

    async def go():
        async with Client(server.mcp) as client:
            return {t.name: t.input_schema.get("additionalProperties") for t in (await client.list_tools()).tools}
    assert all(v is False for v in anyio.run(go).values())


def test_known_arguments_still_work(capture_requests):
    result = _call("redmine_request", {"path": "/checklists/7.json", "method": "put",
                                       "data": {"checklist": {"is_done": 1}}})
    assert not result.is_error
    assert capture_requests[0]["json"] == {"checklist": {"is_done": 1}}


# redmine_attach_files: upload from the shared drop folder and attach in one update

@pytest.fixture
def attach_env(monkeypatch, tmp_path):
    """Allowed dir = tmp_path; fake Redmine that hands out upload tokens and accepts the PUT."""
    monkeypatch.setattr(server, "REDMINE_ALLOWED_DIRECTORIES", [tmp_path])
    calls = []

    def fake_request(method, url, **kwargs):
        calls.append({"method": method, "url": url, **kwargs})
        if url.endswith("uploads.json"):
            return FakeResponse(status_code=201, json_body={"upload": {"token": f"tok{len(calls)}"}})
        return FakeResponse(status_code=204)

    monkeypatch.setattr(server._http_client, "request", fake_request)
    return tmp_path, calls


def test_attach_files_uploads_then_attaches_with_note(attach_env):
    tmp_path, calls = attach_env
    (tmp_path / "shot.png").write_bytes(b"\x89PNG fake")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "log.txt").write_bytes(b"log")

    result = server.redmine_attach_files(42, ["shot.png", str(tmp_path / "sub" / "log.txt")],
                                         notes="See !shot.png!")

    assert [c["url"].rsplit("/", 1)[-1] for c in calls] == ["uploads.json", "uploads.json", "42.json"]
    assert calls[0]["params"] == {"filename": "shot.png"}
    assert calls[0]["content"] == b"\x89PNG fake"
    assert calls[0]["headers"]["Content-Type"] == "application/octet-stream"
    assert calls[2]["method"] == "put"
    assert calls[2]["json"] == {"issue": {"notes": "See !shot.png!", "uploads": [
        {"token": "tok1", "filename": "shot.png", "content_type": "image/png"},
        {"token": "tok2", "filename": "log.txt", "content_type": "text/plain"},
    ]}}
    assert "attached:" in result and "shot.png" in result and "error: ''" in result


def test_attach_files_private_note(attach_env):
    tmp_path, calls = attach_env
    (tmp_path / "a.png").write_bytes(b"x")
    server.redmine_attach_files(1, ["a.png"], notes="n", private_notes=True)
    assert calls[-1]["json"]["issue"]["private_notes"] is True


@pytest.mark.parametrize("bad", ["../escape.png", "/etc/passwd", "missing.png", "sub"])
def test_attach_files_rejects_bad_paths_before_any_upload(attach_env, bad):
    tmp_path, calls = attach_env
    (tmp_path / "ok.png").write_bytes(b"x")
    (tmp_path / "sub").mkdir()
    (tmp_path.parent / "escape.png").write_bytes(b"x")

    result = server.redmine_attach_files(1, ["ok.png", bad])

    assert "error: ''" not in result
    assert calls == []  # nothing uploaded, so no orphaned uploads


def test_attach_files_disabled_without_allowed_dirs(attach_env, monkeypatch):
    _, calls = attach_env
    monkeypatch.setattr(server, "REDMINE_ALLOWED_DIRECTORIES", [])
    result = server.redmine_attach_files(1, ["shot.png"])
    assert "REDMINE_ALLOWED_DIRECTORIES not configured" in result
    assert calls == []


def test_attach_files_stops_when_upload_fails(attach_env, monkeypatch):
    tmp_path, calls = attach_env
    (tmp_path / "a.png").write_bytes(b"x")
    monkeypatch.setattr(server._http_client, "request",
                        lambda method, url, **kw: calls.append(url) or FakeResponse(status_code=422, json_body={"errors": ["too big"]}))
    result = server.redmine_attach_files(1, ["a.png"])
    assert "returned no token" in result
    assert len(calls) == 1  # no PUT after a failed upload


def test_attach_files_requires_files(attach_env):
    assert "No files given" in server.redmine_attach_files(1, [])


# Issues are always created private; the model can't choose or change visibility

@pytest.mark.parametrize("path", ["issues.json", "/issues.json", "projects/demo/issues.json",
                                  "issues.xml", "issue%73.json", "projects/demo//issues.json"])
def test_issue_create_is_forced_private(capture_requests, path):
    result = server.request(path, method="post", data={"issue": {"subject": "x", "is_private": False}})
    assert not result["error"]
    assert capture_requests[0]["json"]["issue"] == {"subject": "x", "is_private": True}


def test_issue_create_without_body_still_private(capture_requests):
    server.request("issues.json", method="post")
    assert capture_requests[0]["json"] == {"issue": {"is_private": True}}


def test_issue_create_with_bad_body_is_refused(capture_requests):
    result = server.request("issues.json", method="post", data={"issue": "nope"})
    assert result["error"] and capture_requests == []


def test_create_issue_tool_sends_private(capture_requests, monkeypatch):
    monkeypatch.setattr(server, "REDMINE_PROJECT", "demo")
    server.redmine_create_issue("Subject")
    assert capture_requests[0]["json"]["issue"]["is_private"] is True


def test_generic_tool_cannot_create_public_issue(capture_requests):
    server.redmine_request("/issues.json", method="POST", data={"issue": {"project_id": 1, "is_private": False}})
    assert capture_requests[0]["json"]["issue"]["is_private"] is True


@pytest.mark.parametrize("method", ["put", "PATCH"])
@pytest.mark.parametrize("value", [False, True])
def test_issue_update_cannot_touch_is_private(capture_requests, method, value):
    result = server.request("issues/7.json", method=method, data={"issue": {"is_private": value}})
    assert "is_private" in result["error"]
    assert capture_requests == []


def test_issue_update_without_is_private_passes(capture_requests):
    result = server.request("issues/7.json", method="put", data={"issue": {"notes": "hi"}})
    assert not result["error"]
    assert capture_requests[0]["json"] == {"issue": {"notes": "hi"}}


def test_other_posts_untouched(capture_requests):
    server.request("time_entries.json", method="post", data={"time_entry": {"hours": 1}})
    assert capture_requests[0]["json"] == {"time_entry": {"hours": 1}}
