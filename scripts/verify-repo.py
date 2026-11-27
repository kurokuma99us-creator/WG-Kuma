#!/usr/bin/env python3
"""Cross-platform static & structural verifier for WG-Kuma."""
import pathlib
import re
import shutil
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


def validate_unified_patch(patch_path: pathlib.Path) -> list[str]:
    """Validate unified diff structure and exact @@ -a,b +c,d @@ hunk line counts."""
    issues = []
    lines = patch_path.read_text(encoding="utf-8").splitlines()
    hunk_rx = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
    i = 0
    hunks_found = 0
    while i < len(lines):
        m = hunk_rx.match(lines[i])
        if not m:
            i += 1
            continue
        hunks_found += 1
        expected_old = int(m.group(2)) if m.group(2) is not None else 1
        expected_new = int(m.group(4)) if m.group(4) is not None else 1
        got_old = 0
        got_new = 0
        hunk_line = i + 1
        i += 1
        while i < len(lines):
            ln = lines[i]
            if ln.startswith("--- ") or ln.startswith("+++ ") or ln.startswith("@@ ") or ln.startswith("diff --git "):
                break
            if ln.startswith("\\ No newline at end of file"):
                i += 1
                continue
            if ln.startswith(" "):
                got_old += 1
                got_new += 1
            elif ln.startswith("-"):
                got_old += 1
            elif ln.startswith("+"):
                got_new += 1
            else:
                issues.append(f"{patch_path.name}:L{i+1} unexpected hunk line prefix: {ln[:30]!r}")
                break
            i += 1
        if got_old != expected_old or got_new != expected_new:
            issues.append(
                f"{patch_path.name}:L{hunk_line} hunk mismatch: "
                f"header expects -{expected_old} +{expected_new}, actual -{got_old} +{got_new}"
            )
    if hunks_found == 0:
        issues.append(f"{patch_path.name}: no unified diff hunks found")
    return issues


# 1. Verify LF line endings on all Unix scripts, patches, Go/C/Swift/plist/md/txt files
lf_exts = {".sh", ".patch", ".c", ".go", ".swift", ".plist", ".yml", ".py", ".md", ".txt"}
crlf_files = []
for p in ROOT.rglob("*"):
    if not p.is_file() or any(part in (".git", ".build", "dist") for part in p.parts):
        continue
    if p.suffix in lf_exts:
        if b"\r\n" in p.read_bytes():
            crlf_files.append(p.relative_to(ROOT).as_posix())
check(not crlf_files, f"All Unix/source files use LF line endings (CRLF found: {crlf_files})")

# 2. Verify bash -n syntax (and shellcheck when installed) on every shell script
sh_files = sorted(list((ROOT / "engine").glob("*.sh")) + list((ROOT / "scripts").glob("*.sh")))
bash_failures = []
for sh in sh_files:
    proc = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True)
    if proc.returncode != 0:
        bash_failures.append(f"{sh.relative_to(ROOT)}: {proc.stderr.strip()}")
check(not bash_failures, f"All {len(sh_files)} shell scripts pass bash -n ({bash_failures})")

shellcheck = shutil.which("shellcheck")
if shellcheck and sh_files:
    sc_failures = []
    for sh in sh_files:
        proc = subprocess.run([shellcheck, "-S", "warning", "-x", str(sh)], capture_output=True, text=True)
        if proc.returncode != 0:
            sc_failures.append(f"{sh.relative_to(ROOT)}:\n{proc.stdout.strip()}")
    check(not sc_failures, f"All {len(sh_files)} shell scripts pass shellcheck -S warning")
    if sc_failures:
        for f in sc_failures:
            print(f)
else:
    print("[SKIP] shellcheck not installed in this environment")

# 3. Validate Info.plist XML & required Location Services keys
plist_path = ROOT / "app" / "Resources" / "Info.plist"
try:
    ET.parse(plist_path)
    plist_text = plist_path.read_text(encoding="utf-8")
    check(
        "NSLocationWhenInUseUsageDescription" in plist_text and "NSLocationUsageDescription" in plist_text,
        "Info.plist is valid XML with Location Services usage descriptions",
    )
except Exception as exc:
    check(False, f"Info.plist XML parse error: {exc}")

# 4. Validate wireguard-go minimal patch (real hunk count verification) + real Go overlay files
main_patch = ROOT / "engine" / "patches" / "wireguard-go-main.patch"
overlay_dir = ROOT / "engine" / "wireguard-overlay"
check(main_patch.is_file(), "Minimal engine/patches/wireguard-go-main.patch exists")
check(not (ROOT / "engine" / "patches" / "wireguard-go-wgkuma.patch").exists(),
      "Legacy monolithic wireguard-go-wgkuma.patch has been removed")
if main_patch.is_file():
    patch_lines = main_patch.read_text(encoding="utf-8").splitlines()
    check(len(patch_lines) <= 25, f"wireguard-go-main.patch stays minimal ({len(patch_lines)} lines <= 25)")
    patch_issues = validate_unified_patch(main_patch)
    check(not patch_issues, f"wireguard-go-main.patch hunk line counts are valid ({patch_issues})")

required_overlays = [
    "source_nat.go",
    "source_nat_test.go",
    "conn/nowake_darwin.go",
    "conn/nowake_darwin_test.go",
]
missing_overlays = [rel for rel in required_overlays if not (overlay_dir / rel).is_file()]
check(not missing_overlays, f"All 4 wireguard-go Go overlay files exist (missing: {missing_overlays})")
if not missing_overlays:
    nat_src = (overlay_dir / "source_nat.go").read_text(encoding="utf-8")
    nat_test = (overlay_dir / "source_nat_test.go").read_text(encoding="utf-8")
    nowake_src = (overlay_dir / "conn" / "nowake_darwin.go").read_text(encoding="utf-8")
    check("WG_DNS_SERVER" in nat_src, "wireguard-overlay/source_nat.go includes WG_DNS_SERVER port-53 DNAT")
    check("TestDNSDNATUDPAndReply" in nat_test, "wireguard-overlay/source_nat_test.go includes DNS DNAT Go tests")
    check("soNoWakeFromSleep" in nowake_src, "wireguard-overlay/conn/nowake_darwin.go includes SO_NOWAKEFROMSLEEP")

# 5. Verify licensing & open-source compliance files exist
check((ROOT / "LICENSE").is_file(), "LICENSE exists")
check((ROOT / "THIRD-PARTY-NOTICES.txt").is_file(), "THIRD-PARTY-NOTICES.txt exists")
check((ROOT / "LICENSES" / "GPL-2.0-only.txt").is_file(), "LICENSES/GPL-2.0-only.txt exists")
check((ROOT / "AGENTS.md").is_file(), "AGENTS.md AI architecture guide exists")

# 6. Verify no personal SSH host/IP leaked in remote-build-mac.ps1
remote_ps1 = (ROOT / "scripts" / "remote-build-mac.ps1").read_text(encoding="utf-8")
check("10.6.0.2" not in remote_ps1 and "yangjianxiong" not in remote_ps1,
      "scripts/remote-build-mac.ps1 contains no hardcoded personal SSH target")

# 7. Verify isolated namespace & regression invariants (supports both legacy Bash M1 and Swift Engine M2+)
engine_sh = list((ROOT / "engine").glob("*.sh"))
if engine_sh:
    install_text = (ROOT / "engine" / "install.sh").read_text(encoding="utf-8")
    route_text = (ROOT / "engine" / "route.sh").read_text(encoding="utf-8")
    common_text = (ROOT / "engine" / "lib-common.sh").read_text(encoding="utf-8")
    up_text = (ROOT / "engine" / "up.sh").read_text(encoding="utf-8")
    check("com.apple/wg-kuma" in common_text, "Dedicated PF anchor com.apple/wg-kuma configured")
    check("/etc/sudoers.d/wg-kuma" in install_text, "Dedicated sudoers /etc/sudoers.d/wg-kuma configured")
    check("7900" in route_text and "8700" in route_text, "Dedicated GID range 7900-8699 enforced")
    check("IFS='=' read" not in up_text and 'IFS="=" read' not in up_text,
          "up.sh preserves trailing '=' padding in Base64 WireGuard keys")
    check("inet from %s to any no state" in route_text,
          "route.sh inbound tunnel return rule uses 'no state' so TCP SYN-ACK replies match")
else:
    constants_file = ROOT / "app" / "Sources" / "WGKumaCore" / "Protocol" / "EngineConstants.swift"
    pf_file = ROOT / "app" / "Sources" / "WGKumaEngineCore" / "Commands" / "RoutePFCommand.swift"
    check(constants_file.is_file(), "Swift EngineConstants.swift exists")
    check(pf_file.is_file(), "Swift RoutePFCommand.swift exists")
    if constants_file.is_file():
        ct = constants_file.read_text(encoding="utf-8")
        check("com.apple/wg-kuma" in ct, "Dedicated PF anchor com.apple/wg-kuma configured in EngineConstants")
        check("/etc/sudoers.d/wg-kuma" in ct, "Dedicated sudoers /etc/sudoers.d/wg-kuma configured in EngineConstants")
        check("7900" in ct and "8700" in ct, "Dedicated GID range 7900..<8700 enforced in EngineConstants")
    if pf_file.is_file():
        pt = pf_file.read_text(encoding="utf-8")
        check("no state" in pt, "RoutePFCommand inbound tunnel return rule uses 'no state'")

if errors:
    print(f"\nVerification FAILED with {len(errors)} error(s).")
    sys.exit(1)
print("\nAll static checks PASSED.")
