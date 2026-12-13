"""RPAForge integration wrapper.

Integrates RPAForge (https://github.com/chelslava/rpaforge, Apache-2.0)
as the automation engine for anti-detect profiles.

RPAForge provides:
- Visual workflow designer concepts (activities, libraries)
- Playwright-based WebUI automation with smart selectors
- Action recorder, debugger, variable management
- Flow control (loops, conditions), error handling

This wrapper connects RPAForge's engine to our Camoufox/Patchright
profile pages.
"""

import os

# Vendored RPAForge tree (activity catalogue reference only; the
# executor is our own engine — see get_engine_info).
_VENDOR = os.path.normpath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..",
    "vendor", "rpaforge"))

RPAFORGE_AVAILABLE = False
RPAFORGE_ERROR = None

try:
    _core_init = os.path.join(_VENDOR, "core", "__init__.py")
    RPAFORGE_AVAILABLE = os.path.exists(_core_init) or os.path.isdir(
        os.path.join(_VENDOR, "core", "engine"))
except Exception as e:
    RPAFORGE_ERROR = str(e)


def get_engine_info():
    """Return what actually executes (Phase 5 / E12 honesty).

    The vendored RPAForge tree is a design/activity reference; the
    executor is our own engine (src/rpa/engine.py) running activity
    steps converted by src/rpa/bridge.py. Recorder/debugger/flow
    control/desktop automation do NOT exist here and are no longer
    advertised.
    """
    return {
        "name": "Workflow activities (RPAForge catalogue, own engine)",
        "version": "vendored catalogue",
        "license": "Apache-2.0",
        "url": "https://github.com/chelslava/rpaforge",
        # The executor (our engine) is always available; the vendored
        # catalogue is reported separately and honestly.
        "available": True,
        "catalogue_vendored": RPAFORGE_AVAILABLE,
        "error": RPAFORGE_ERROR,
        "executor": "src/rpa/engine.py activity steps",
        "features": [
            "Workflow builder (activities -> runnable recipe)",
            "Playwright web automation on profile pages",
            "Self-healing selectors (fallbacks/heal hints, opt-in "
            "promotion with version rollback)",
            "CSV/XLSX data rows, human handoff, resume",
        ],
        "not_available": [
            "action recorder", "debugger", "loops/conditions",
            "desktop UI automation",
        ],
    }


def list_webui_activities():
    """List executable WebUI activities (15).

    RPAForge's catalogue has 17; Open/Close Browser are handled by
    profile launch/stop, not step execution, and are not listed.
    """
    # Core web automation activities from RPAForge WebUI library.
    return [
        {"name": "Navigate To", "desc": "Go to URL"},
        {"name": "Click", "desc": "Click element by smart selector"},
        {"name": "Input Text", "desc": "Type into field (instant fill; humanize option for human typing)"},
        {"name": "Get Text", "desc": "Extract element text"},
        {"name": "Wait For Element", "desc": "Wait for selector"},
        {"name": "Screenshot", "desc": "Capture page screenshot"},
        {"name": "Execute JavaScript", "desc": "Run JS in page"},
        {"name": "Select Option", "desc": "Choose dropdown option"},
        {"name": "Check Checkbox", "desc": "Toggle checkbox"},
        {"name": "Upload File", "desc": "Upload via file input"},
        {"name": "Handle Dialog", "desc": "Accept/dismiss dialogs"},
        {"name": "Get Attribute", "desc": "Read element attribute"},
        {"name": "Scroll To", "desc": "Scroll element into view"},
        {"name": "Hover", "desc": "Hover over element"},
        {"name": "Press Key", "desc": "Keyboard input"},
    ]
