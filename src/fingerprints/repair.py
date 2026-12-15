"""Persona identity repair helpers (master-scan lane3 F5/F6/F9).

Pure functions returning the changed-fields dict; the caller
(manager.repair_and_persist, owned by lane6) persists them.
Wiring: ``changed.update(repair_identity_fields(persona))`` inside
repair_and_persist, before the launch gate. Until wired, the
spoofer's presented-identity normalization covers Patchright and
the pin heal/display covers Camoufox, so nothing incoherent is
presented; this module makes the STORED persona coherent too.

Principles: vendor-only WebGL fix keeps the GPU model (F6: the
old repair replaced an RTX 4070 with pool[0] RTX 3060 and
persisted the drift); OS-impossible GPUs redraw a pool pair;
numeric fields clamp to presented-possible values.
"""

import copy

_GPU_TOKENS = ("NVIDIA", "Intel", "AMD", "Qualcomm", "Apple", "Mesa")


def _gpu_token(text):
    for token in _GPU_TOKENS:
        if token in str(text or ""):
            return token
    return None


def _os_impossible(os_name, renderer):
    r = str(renderer or "")
    if os_name == "macos":
        return any(t in r for t in ("NVIDIA", "Adreno", "Direct3D",
                                    "Radeon RX", "GeForce"))
    if os_name in ("windows", "linux"):
        if "Apple" in r:
            return True
    if os_name == "linux" and ("Direct3D" in r or "Metal" in r):
        return True
    if os_name == "windows" and ("Metal" in r or "Mesa" in r
                                 and "ANGLE" not in r):
        return True
    return False


def repair_identity_fields(persona):
    """Changed-fields dict repairing presented-impossible identity.

    Covers: empty/OS-impossible WebGL pair (pool redraw),
    vendor/renderer token mismatch (vendor-only rewrite, model
    kept), touch_points != 0, cross-OS fonts, color_depth,
    device_pixel_ratio, device_memory cap, missing canvas_seed.
    Never raises on sparse personas; unknown OS/engine = {}.
    """
    if not isinstance(persona, dict):
        return {}
    os_name = str(persona.get("os") or "").lower()
    if os_name not in ("windows", "macos", "linux"):
        return {}
    from src.fingerprints.generator import (
        _WEBGL_POOLS, _WEBGL_POOLS_CHROMIUM)
    from src.fingerprints.validator import normalize_engine
    engine = normalize_engine(persona.get("engine")) or "camoufox"
    pools = _WEBGL_POOLS_CHROMIUM if engine == "patchright" \
        else _WEBGL_POOLS
    changed = {}
    vendor = str(persona.get("webgl_vendor") or "")
    renderer = str(persona.get("webgl_renderer") or "")
    if not renderer or _os_impossible(os_name, renderer):
        # Deterministic pool pick seeded by existing seed/screen so
        # repeat repairs converge instead of churning identity.
        seed = str(persona.get("canvas_seed") or persona.get("name")
                   or "")
        import hashlib
        idx = int(hashlib.sha256(seed.encode()).hexdigest(), 16) \
            % len(pools[os_name])
        new_vendor, new_renderer = pools[os_name][idx]
        if new_vendor != vendor:
            changed["webgl_vendor"] = new_vendor
        if new_renderer != renderer:
            changed["webgl_renderer"] = new_renderer
    else:
        renderer_token = _gpu_token(renderer)
        vendor_token = _gpu_token(vendor)
        if renderer_token and vendor_token != renderer_token:
            # Vendor-only fix (F6): keep the GPU model verbatim.
            if engine == "patchright":
                new_vendor = "Google Inc. (%s)" % renderer_token
            elif vendor.startswith("Google Inc."):
                new_vendor = "Google Inc."
            elif renderer_token == "Apple":
                new_vendor = "Apple Inc."
            else:
                new_vendor = renderer_token
            if new_vendor != vendor:
                changed["webgl_vendor"] = new_vendor
        if not vendor and renderer_token:
            changed["webgl_vendor"] = (
                "Google Inc. (%s)" % renderer_token
                if engine == "patchright" else renderer_token)
    if persona.get("touch_points") not in (0, None):
        changed["touch_points"] = 0
    fonts = persona.get("fonts")
    if isinstance(fonts, list) and fonts:
        from src.fingerprints.validator import (
            _APPLE_ONLY_FONTS, _WINDOWS_ONLY_FONTS)
        drop = _APPLE_ONLY_FONTS if os_name == "windows" else \
            _WINDOWS_ONLY_FONTS if os_name == "macos" else \
            {"Segoe UI", "Calibri", "San Francisco", "SF Pro",
             "Geneva"}
        kept = [f for f in fonts if f not in drop]
        if os_name == "windows" and not (
                set(kept) & _WINDOWS_ONLY_FONTS):
            kept = kept + ["Calibri", "Segoe UI"]
        if os_name == "macos" and not (
                set(kept) & _APPLE_ONLY_FONTS):
            kept = kept + ["Helvetica", "Geneva"]
        if os_name == "linux" and not set(kept) & {
                "DejaVu Sans", "Liberation Sans", "Noto Sans",
                "Ubuntu"}:
            kept = kept + ["DejaVu Sans", "Liberation Sans"]
        if kept != fonts:
            changed["fonts"] = kept
    if persona.get("color_depth") not in (24, 30, None):
        changed["color_depth"] = 24
    elif persona.get("color_depth") == 30 and os_name != "macos":
        changed["color_depth"] = 24
    dpr = persona.get("device_pixel_ratio")
    if dpr is not None and (isinstance(dpr, bool)
                            or not isinstance(dpr, (int, float))
                            or float(dpr) not in (
                                1, 1.25, 1.5, 1.75, 2, 2.25, 2.5, 3)):
        try:
            value = float(dpr)
        except (TypeError, ValueError):
            value = 1
        allowed = (1, 1.25, 1.5, 1.75, 2, 2.25, 2.5, 3)
        changed["device_pixel_ratio"] = min(
            allowed, key=lambda a: abs(a - value)) \
            if 0.5 <= value <= 3 else 1
    dm = persona.get("device_memory")
    if isinstance(dm, (int, float)) and not isinstance(dm, bool) \
            and float(dm) > 8:
        changed["device_memory"] = 8
    if not (isinstance(persona.get("canvas_seed"), str)
            and persona["canvas_seed"]):
        import secrets
        changed["canvas_seed"] = secrets.token_hex(8)
    return changed


def repaired_persona(persona):
    """Deep copy of persona with repair fields applied."""
    out = copy.deepcopy(persona or {})
    out.update(repair_identity_fields(out))
    return out
