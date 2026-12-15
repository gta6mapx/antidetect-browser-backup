#!/usr/bin/env python3
"""Patch Camoufox's policies.json to enable Google search.

Camoufox intentionally disables search engines via
distribution/policies.json (Remove: [Google, ...], PreventInstalls: true).
This script patches it to allow Google search.

Run once on Windows:
    python pc\\fix_search.py
"""
import json
import os
import subprocess
import sys

def find_camoufox_policies():
    """Find Camoufox policies.json in standard locations."""
    candidates = []
    # Windows: %LOCALAPPDATA%\\camoufox\\...
    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        base = os.path.join(local_app, "camoufox")
        if os.path.isdir(base):
            for root, dirs, files in os.walk(base):
                if "policies.json" in files and "distribution" in root:
                    candidates.append(os.path.join(root, "policies.json"))
    # Also check .cache (Linux/Mac)
    home = os.path.expanduser("~")
    for cache_dir in [os.path.join(home, ".cache", "camoufox")]:
        if os.path.isdir(cache_dir):
            for root, dirs, files in os.walk(cache_dir):
                if "policies.json" in files and "distribution" in root:
                    candidates.append(os.path.join(root, "policies.json"))
    return candidates

def patch_policies(path):
    """Patch policies.json to enable Google search."""
    with open(path, "rb") as f:
        original = f.read()
    data = json.loads(original.decode("utf-8"))
    
    if not isinstance(data, dict):
        raise ValueError("policies.json root is not an object")
    policies = data.get("policies", {})
    if not isinstance(policies, dict):
        raise ValueError("policies.json 'policies' is not an object")
    search = policies.get("SearchEngines", {})
    if not isinstance(search, dict):
        raise ValueError("policies.json 'SearchEngines' is not an object")
    
    # Remove Google from the Remove list.
    remove_list = search.get("Remove", [])
    if "Google" in remove_list:
        remove_list.remove("Google")
        print(f"  Removed 'Google' from Remove list")
    
    # Allow installs.
    if search.get("PreventInstalls"):
        search["PreventInstalls"] = False
        print(f"  Set PreventInstalls=False")
    
    # Add Google as a custom engine.
    search["Add"] = search.get("Add", [])
    # Remove existing Google entry if present.
    search["Add"] = [e for e in search["Add"] if e.get("Name") != "Google"]
    search["Add"].append({
        "Name": "Google",
        "URLTemplate": "https://www.google.com/search?q={searchTerms}",
        "Method": "GET",
        "Alias": "google",
        "Description": "Google Search"
    })
    print(f"  Added Google search engine")
    
    # Set as default.
    search["Default"] = "Google"
    print(f"  Set Default=Google")
    
    policies["SearchEngines"] = search
    data["policies"] = policies
    
    # Backup original (exact bytes, once).
    backup = path + ".backup"
    if not os.path.exists(backup):
        with open(backup, "wb") as f:
            f.write(original)
        print(f"  Backup saved to {backup}")

    # Atomic overwrite: a crash mid-write must not corrupt policies.json.
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)
    print(f"  Patched {path}")

def browser_running():
    """True if a Camoufox process is up (patching under it can be
    overwritten on exit / not picked up until restart anyway)."""
    try:
        if os.name == "nt":
            out = subprocess.run(
                ["tasklist", "/FI", "IMAGENAME eq camoufox.exe"],
                capture_output=True, text=True, timeout=10).stdout
            return "camoufox.exe" in out.lower()
        return subprocess.run(["pgrep", "-x", "camoufox"],
                              capture_output=True, timeout=10).returncode == 0
    except Exception:
        return False  # cannot tell: patching is still better than refusing


def main():
    print("Camoufox Search Fix")
    if browser_running():
        print("ERROR: Camoufox profile browser chal raha hai - pehle "
              "saare profiles band karo, phir ye script chalao.")
        return 1
    print("=" * 40)
    candidates = find_camoufox_policies()
    if not candidates:
        print("ERROR: Could not find Camoufox policies.json")
        print("Make sure Camoufox is installed.")
        return 1
    patched = 0
    failed = 0
    for path in candidates:
        print(f"\nPatching: {path}")
        try:
            patch_policies(path)
            patched += 1
        except Exception as e:
            failed += 1
            print(f"  ERROR: {e}")
    if failed:
        print(f"\nFAILED: {failed} of {len(candidates)} file(s) could not "
              "be patched. Search fix is NOT fully applied.")
        return 1
    print("\nDone! Restart the browser for changes to take effect.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
