"""One clone semantics for every surface (Phase 4 / C7).

GUI "copy" and v1 "clone" used to be opposite operations: copy
duplicated canvas seed + proxy (with password) + platform account +
remark + startup URLs (a silent identity-linking hazard), clone
deliberately did none of that. Both now call :func:`clone_profile`:

* FRESH fingerprint identity (new canvas seed + re-pinned identity);
  configuration (modes, timezone/locale/geolocation, group, tags,
  client_tag, template) is inherited;
* NO session state: cookies/cookie_json, startup URLs, extensions
  and TOTP are never copied, and the result says so explicitly;
* proxy only when explicitly passed (never silently share the
  source's exit IP / credentials);
* platform_acct/remark (account identity) not copied;
* os/engine overrides are honoured coherently: the clone is
  generated for the requested os/engine, so its UA family matches
  (the old copy kept a Chrome UA on a Camoufox clone).
"""

import src._vendor  # noqa: F401

#: Configuration a clone inherits (never identity/session fields).
CLONE_FIELDS = (
    "timezone", "locale", "geolocation", "humanize",
    "timezone_mode", "language_mode", "webrtc_mode", "location_mode",
    "location_perm", "display_lang_mode", "screen_mode", "fonts_mode",
    "webgl_mode", "webgpu_mode", "noise_canvas", "noise_webgl",
    "noise_audio", "noise_mediadevice", "noise_clientrects",
    "noise_speech", "ext_mode", "sync_mode", "bsettings_mode",
    "random_fingerprint", "restore_tabs",
    "hardware_acceleration", "display_locale",
)


def clone_profile(manager, source_name, new_name, proxy=None,
                  os_name=None, engine=None, tags=None,
                  client_tag=None, extra_overrides=None):
    """Clone ``source_name`` to ``new_name``; return (persona, notes).

    ``proxy`` is the explicit opt-in proxy dict (or None for direct).
    Raises KeyError for an unknown/trashed source, ValueError for a
    bad name/os/engine or a duplicate.
    """
    source = manager.get(source_name)
    if source.get("deleted_at") is not None:
        raise ValueError(
            "source profile '%s' is in trash" % source_name)
    # L6-05: cloning over a trashed name purged the trash first;
    # a later clone failure then left nothing at all. Refuse like
    # every importer (H4) — trash stays recoverable.
    try:
        _target = manager.get(new_name)
    except KeyError:
        _target = None
    if _target is not None and _target.get("deleted_at") is not None:
        raise ValueError(
            "profile '%s' is in trash; restore or permanently "
            "delete it before cloning over the name" % new_name)
    overrides = {k: source[k] for k in CLONE_FIELDS
                 if source.get(k) is not None}
    _ua_override = None
    if extra_overrides:
        # Explicit caller fields win, but identity/session fields
        # can never ride in through here. Named create() params
        # (proxy/name/os/engine/tags/...) are refused with a clear
        # error instead of TypeError: multiple values (L2).
        _named = {"name", "os", "proxy", "client_tag", "template",
                  "generator", "engine", "tags"}
        bad = sorted(set(extra_overrides) & _named)
        if bad:
            raise ValueError(
                "extra_overrides may not set %s; use the named "
                "clone_profile parameters" % ", ".join(bad))
        # L6-24: identity/session fields used to be silently
        # dropped — the caller believed e.g. remark applied.
        # Refuse loudly like the named params above.
        _dropped = sorted(set(extra_overrides) & {
            "canvas_seed", "cookie_json", "cookies",
            "platform_acct", "remark", "startup_urls"})
        if _dropped:
            raise ValueError(
                "extra_overrides may not set %s; a clone never "
                "copies identity/session fields"
                % ", ".join(_dropped))
        for key, value in extra_overrides.items():
            if key == "user_agent":
                _ua_override = value  # applied after identity reset
            else:
                overrides[key] = value
    persona = manager.create(
        new_name,
        os=os_name or source.get("os") or "windows",
        proxy=proxy,
        client_tag=(client_tag if client_tag is not None
                    else source.get("client_tag")),
        template=source.get("template"),
        engine=engine or source.get("engine") or "camoufox",
        tags=tags if tags is not None else (source.get("tags") or None),
        **overrides)
    # Fresh identity pin in the clone's own dir.
    try:
        from src.fingerprints.pinned import regenerate_fingerprint_fields
        from src import paths as _paths
        fields = regenerate_fingerprint_fields(
            persona, profile_dir=_paths.profile_dir(new_name))
        for key in ("timezone", "locale", "geolocation"):
            if source.get(key) is not None:
                fields[key] = source[key]
        # Regeneration must not resurrect the source identity.
        if fields.get("canvas_seed") == source.get("canvas_seed"):
            import secrets as _secrets
            fields["canvas_seed"] = _secrets.token_hex(8)
        if _ua_override:
            # L2: an explicit UA override must survive identity
            # regeneration, not be silently overwritten by it.
            fields["user_agent"] = _ua_override
        persona = manager.update(new_name, **fields)
    except Exception as exc:
        # Never leave a half-clone claiming a fresh identity.
        manager.delete(new_name, permanent=True)
        raise ValueError("clone identity reset failed: %s" % exc)
    if source.get("group_name"):
        try:
            manager.create_group(source["group_name"])
        except ValueError:
            pass
        manager.assign_group(new_name, source["group_name"])
        persona = manager.get(new_name)
    notes = {
        "cloned_from": source_name,
        "identity": "fresh (new canvas seed + fingerprint)",
        "session_copied": False,
        "cookies_copied": False,
        "extensions_copied": False,
        "totp_copied": False,
        "proxy_copied": bool(proxy),
        "platform_acct_copied": False,
    }
    return persona, notes
