#!/usr/bin/env python3
"""Regression: the Edit Profile dialog must SHOW the current proxy.

Bug (reported by the user, Dec 9 2026): a profile whose proxy is a
custom proxy (host/port/credentials stored on the persona, no
saved-list name) opened in Edit Profile showed EMPTY proxy fields —
the user concluded the proxy "did not come over" and the profile had
no proxy. Root cause: fillEditForm() in app.js reset the proxy tab to
Custom mode and cleared every custom field, but never filled them
from the profile's existing proxy (fp.proxy, which the server does
send in GET /api/profiles/{name}); the saved-proxy dropdown was the
only thing populated, and only from proxy.name.

These are static wiring tests in the style of test_issue_fixes.py:
they pin the fill behaviour in app.js so the fields cannot silently
go back to always-empty.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

ROOT = os.path.join(os.path.dirname(__file__), "..")


def _read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def test_edit_form_fills_custom_proxy_fields():
    js = _read("src/gui/static/app.js")
    for field in ("type", "host", "port", "user", "pass", "name"):
        needle = '$("edit-px-%s").value = curPx.' % field
        assert needle in js, "edit form never fills %s from the proxy" % field
    assert "curPx.username" in js
    # SECURITY.md role model: only admin receives the stored proxy
    # password; member/viewer get pw_set instead. The fill must
    # therefore tolerate a missing password (empty field), never
    # assume the secret is present for every role.
    assert 'curPx.password || ""' in js


def test_edit_form_shows_saved_tab_for_named_proxy():
    js = _read("src/gui/static/app.js")
    # A proxy that only has a saved-list name must switch the dialog to
    # the Saved tab so the dropdown selection is visible.
    assert 'b.dataset.val === "saved"' in js
    assert '$("edit-proxy-custom").hidden = true' in js


def test_server_sends_proxy_to_edit_dialog():
    srv = _read("src/gui/server.py")
    assert '"proxy": persona.get("proxy")' in srv


def test_member_secret_model_matches_security_md():
    # The shaped view (member/viewer) carries pw_set, not the secret;
    # pinning curPx.password as always-present would lock in the
    # SECURITY.md-violating behaviour. Behavioural proof lives in
    # test_credential_leaks.py::test_gui_detail_admin_full_member_shaped.
    security = _read("SECURITY.md")
    assert "cannot read stored secrets" in security


def test_edit_proxy_fields_exist_in_html():
    html = _read("src/gui/static/index.html")
    for element_id in ("edit-px-type", "edit-px-host", "edit-px-port",
                       "edit-px-user", "edit-px-pass", "edit-px-name"):
        assert html.count('id="%s"' % element_id) == 1, element_id
