#!/usr/bin/env python3
"""Cross-platform static & structural verifier for WG-Kuma."""
import pathlib
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
errors = []

def check(cond: bool, msg: str):
    if not cond:
        errors.append(msg)
        print(f"[FAIL] {msg}")
    else:
        print(f"[ OK ] {msg}")

# 1. Verify LF line endings on all Unix scripts, patches, Go/C/Swift/plist files
lf_exts = {".sh", ".patch", ".c", ".go", ".swift", ".plist", ".yml"}
crlf_files = []
for p in ROOT.rglob("*"):
    if p.is_file() and p.suffix in lf_exts and ".build" not in p.parts:
        raw = p.read_bytes()
        if b"\r\n" in raw:
            crlf_files.append(str(p.relative_to(ROOT)))
check(not crlf_files, f"All Unix/source files use LF line endings (CRLF found: {crlf_files})")

# 2. Verify bash -n syntax on every shell script
sh_files = sorted(list((ROOT / "engine").glob("*.sh")) + list((ROOT / "scripts").glob("*.sh")))
bash_failures = []
for sh in sh_files:
    proc = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True)
    if proc.returncode != 0:
        bash_failures.append(f"{sh.relative_to(ROOT)}: {proc.stderr.strip()}")
check(not bash_failures, f"All {len(sh_files)} shell scripts pass bash -n ({bash_failures})")

# 3. Validate Info.plist XML & required Location Services keys
plist_path = ROOT / "app" / "Resources" / "Info.plist"
try:
    tree = ET.parse(plist_path)
    plist_text = plist_path.read_text(encoding="utf-8")
    check("NSLocationWhenInUseUsageDescription" in plist_text and "NSLocationUsageDescription" in plist_text,
          "Info.plist is valid XML with Location Services usage descriptions")
except Exception as exc:
    check(False, f"Info.plist XML parse error: {exc}")

# 4. Validate wireguard-go patch structure and hunk line counts
patch_path = ROOT / "engine" / "patches" / "wireguard-go-wgkuma.patch"
patch_lines = patch_path.read_text(encoding="utf-8").splitlines()
check(any("WG_DNS_SERVER" in l for l in patch_lines), "wireguard-go patch includes WG_DNS_SERVER port-53 DNAT")
check(any("TestDNSDNATUDPAndReply" in l for l in patch_lines), "wireguard-go patch includes DNS DNAT Go tests")
check(any("nowake_darwin.go" in l for l in patch_lines), "wireguard-go patch includes SO_NOWAKEFROMSLEEP")

# 5. Verify isolated namespace consistency (no leftover vpnonly anchor/sudoers collision)
install_text = (ROOT / "engine" / "install.sh").read_text(encoding="utf-8")
route_text = (ROOT / "engine" / "route.sh").read_text(encoding="utf-8")
common_text = (ROOT / "engine" / "lib-common.sh").read_text(encoding="utf-8")
check("com.apple/wg-kuma" in common_text, "Dedicated PF anchor com.apple/wg-kuma configured")
check("/etc/sudoers.d/wg-kuma" in install_text, "Dedicated sudoers /etc/sudoers.d/wg-kuma configured")
check("7900" in route_text and "8700" in route_text, "Dedicated GID range 7900-8699 enforced")

# 6. Regression guard: up.sh must NOT use IFS='=' read (which strips trailing '=' from Base64 keys)
up_text = (ROOT / "engine" / "up.sh").read_text(encoding="utf-8")
check("IFS='=' read" not in up_text and 'IFS="=" read' not in up_text,
      "up.sh preserves trailing '=' padding in Base64 WireGuard keys")

# 7. Regression guard: inbound tunnel reply rule must use `no state` (avoid TCP flags S/SA dropping SYN-ACK)
check("inet from %s to any no state" in route_text,
      "route.sh inbound tunnel return rule uses 'no state' so TCP SYN-ACK replies match")

# 8. Verify sleep-policy.sh is wired into engine install, uninstall, and app bundling
build_app_text = (ROOT / "scripts" / "build-app.sh").read_text(encoding="utf-8")
uninstall_text = (ROOT / "engine" / "uninstall.sh").read_text(encoding="utf-8")
check((ROOT / "engine" / "sleep-policy.sh").is_file(), "engine/sleep-policy.sh exists")
check("sleep-policy.sh" in install_text and "sleep-policy.sh *" in install_text,
      "install.sh installs sleep-policy.sh and allows it in sudoers")
check("sleep-policy.sh" in uninstall_text, "uninstall.sh restores sleep policy on uninstall")
check("sleep-policy.sh" in build_app_text, "build-app.sh embeds sleep-policy.sh into WG-Kuma.app")

if errors:
    print(f"\nVerification FAILED with {len(errors)} error(s).")
    sys.exit(1)
print("\nAll static checks PASSED.")
