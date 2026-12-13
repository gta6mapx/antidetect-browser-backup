#!/usr/bin/env python3
"""Improvement #3: AdsPower free-plan .txt session import.

SYNTHETIC fixtures only — no real AdsPower .txt export sample exists
yet, so the format is UNPROVEN (see src/migrate/adspower_txt.py). These
tests pin the tolerant parser shapes and the endpoint-ready core
(session-package reuse, counts-only, duplicates skipped).

Runnable: ``.venv/bin/python -m pytest tests/test_adspower_txt.py``
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src._vendor  # noqa: F401

import pytest

from src.migrate import adspower_txt as txt

COOKIES = [
    {"domain": ".example.com", "name": "sess", "value": "s1", "path": "/",
     "secure": True, "httpOnly": True, "session": True,
     "sameSite": "no_restriction"},
    {"domain": "example.com", "name": "perm", "value": "p1", "path": "/",
     "secure": False, "httpOnly": False, "expirationDate": 1893456000,
     "sameSite": "lax"},
]


def test_parse_whole_file_json_with_cookie_json_string():
    text = json.dumps({
        "name": "Store A", "group_name": "shops", "remark": "main",
        "cookie": json.dumps(COOKIES),
        "user_proxy_config": {"proxy_soft": "socks5", "proxy_host": "1.2.3.4",
                              "proxy_port": "1080", "proxy_user": "u",
                              "proxy_password": "p"},
        "open_urls": ["https://example.com/app", "not-a-url"],
    })
    (entry,) = txt.parse_adspower_txt(text)
    assert entry["name"] == "Store A"
    assert entry["group_name"] == "shops"
    assert [c["name"] for c in entry["cookies"]] == ["sess", "perm"]
    assert entry["cookies"][0]["expires"] == -1       # session cookie
    assert entry["proxy"] == {"host": "1.2.3.4", "port": 1080,
                              "username": "u", "password": "p",
                              "type": "socks5"}
    assert entry["tabs"] == ["https://example.com/app"]


def test_parse_local_api_nesting_and_storage_state_cookie_field():
    state = {"cookies": COOKIES,
             "origins": [{"origin": "https://example.com",
                          "localStorage": [{"name": "k", "value": "v"}]}]}
    text = json.dumps({"data": {"list": [
        {"name": "Nested", "cookie_json": json.dumps(state)}]}})
    (entry,) = txt.parse_adspower_txt(text)
    assert entry["name"] == "Nested"
    assert len(entry["cookies"]) == 2
    assert entry["origins"][0]["localStorage"] == [
        {"name": "k", "value": "v"}]


def test_parse_json_lines():
    text = "\n".join([
        json.dumps({"name": "One", "cookie": COOKIES}),
        json.dumps({"name": "Two", "cookies": json.dumps(COOKIES[:1])}),
    ])
    entries = txt.parse_adspower_txt(text)
    assert [e["name"] for e in entries] == ["One", "Two"]
    assert [len(e["cookies"]) for e in entries] == [2, 1]


def test_parse_key_value_blocks():
    text = (
        "name: Block Profile\n"
        "group_name: shops\n"
        "remark: free plan export\n"
        "proxy_type: socks5\n"
        "proxy_host: 5.6.7.8\n"
        "proxy_port: 9050\n"
        "proxy_user: user1\n"
        "proxy_password: pass1\n"
        "open_urls: https://example.com/a, https://example.com/b\n"
        "cookie: %s\n"
        "\n"
        "name=Second\n"
        "cookie=%s\n"
    ) % (json.dumps(COOKIES), json.dumps(COOKIES[:1]))
    entries = txt.parse_adspower_txt(text)
    assert [e["name"] for e in entries] == ["Block Profile", "Second"]
    first = entries[0]
    assert len(first["cookies"]) == 2
    assert first["proxy"]["host"] == "5.6.7.8"
    assert first["proxy"]["port"] == 9050
    assert first["proxy"]["type"] == "socks5"
    assert first["tabs"] == ["https://example.com/a",
                             "https://example.com/b"]
    assert len(entries[1]["cookies"]) == 1


def test_parse_pretty_printed_cookie_json_block():
    text = "name: Pretty\ncookie: %s\n" % json.dumps(COOKIES, indent=2)
    (entry,) = txt.parse_adspower_txt(text)
    assert entry["name"] == "Pretty"
    assert len(entry["cookies"]) == 2


def test_parse_unrecognisable_raises():
    with pytest.raises(ValueError):
        txt.parse_adspower_txt("")
    with pytest.raises(ValueError):
        txt.parse_adspower_txt("just some prose\nwith no fields at all")


def test_build_package_is_v2_counts_shape():
    (entry,) = txt.parse_adspower_txt(json.dumps(
        {"name": "Pkg", "cookie": json.dumps(COOKIES),
         "tabs": ["https://example.com/"]}))
    pkg = txt.build_txt_session_package(entry)
    assert pkg["version"] == 2
    assert pkg["source"] == "adspower-txt"
    assert pkg["tabs"] == [{"url": "https://example.com/", "title": ""}]
    assert len(pkg["storage_state"]["cookies"]) == 2


def test_import_core_reuses_session_package_counts_only(monkeypatch):
    seen = []

    def fake_import(package, profile_manager=None, headless=True):
        seen.append(package)
        if package["profile"]["name"] == "Dupe":
            raise ValueError("profile 'Dupe' already exists")
        return {"profile": package["profile"]["name"],
                "engine": "patchright", "tabs": len(package["tabs"]),
                "cookies_applied": len(
                    package["storage_state"]["cookies"]),
                "session_cookies_made_persistent": 1,
                "origins_applied": 0, "localstorage_items_applied": 0,
                "indexeddb_origins_applied": 0,
                "indexeddb_databases_applied": 0, "origins_skipped": 0}

    monkeypatch.setattr(txt, "import_session_package", fake_import)
    text = "\n".join([
        json.dumps({"name": "Fresh", "cookie": json.dumps(COOKIES),
                    "user_proxy_config": {
                        "proxy_soft": "http", "proxy_host": "1.2.3.4",
                        "proxy_port": "8080", "proxy_password": "secret"}}),
        json.dumps({"name": "Dupe", "cookie": json.dumps(COOKIES)}),
    ])
    result = txt.import_adspower_txt_session(text)
    assert result["format_proven"] is False     # honest until real sample
    assert [s["profile"] for s in result["imported"]] == ["Fresh"]
    assert result["imported"][0]["cookies_applied"] == 2
    assert result["skipped"] == ["Dupe"]
    assert result["errors"] == []
    # secrets never surface in the result
    assert "secret" not in json.dumps(result)
    assert "s1" not in json.dumps(result)
    # ...but the package handed to the session importer carries them
    assert seen[0]["profile"]["proxy"]["password"] == "secret"
    assert seen[0]["version"] == 2
