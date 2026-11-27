#!/usr/bin/env python3
"""Cross-platform static, architectural, and cross-language contract verifier for WG-Kuma."""
import pathlib
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
errors: list[str] = []

MAX_PROD_FILE_LINES = 600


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


def extract_swift_coding_keys(swift_text: str, struct_name: str) -> set[str]:
    m = re.search(rf"struct\s+{struct_name}\b.*?\{{(.*?)\n\}}", swift_text, re.DOTALL)
    if not m:
        return set()
    body = m.group(1)
    enum_m = re.search(r"enum\s+CodingKeys\s*:\s*String\s*,\s*CodingKey\s*\{(.*?)\}", body, re.DOTALL)
    if not enum_m:
        return set()
    keys = set()
    for line in enum_m.group(1).splitlines():
        cm = re.search(r'case\s+(\w+)(?:\s*=\s*"([^"]+)")?', line)
        if cm:
            keys.add(cm.group(2) if cm.group(2) else cm.group(1))
    return keys


def extract_go_json_tags(go_text: str, struct_name: str) -> set[str]:
    m = re.search(rf"type\s+{struct_name}\s+struct\s*\{{(.*?)\}}", go_text, re.DOTALL)
    if not m:
        return set()
    return {jm.group(1).split(",")[0] for jm in re.finditer(r'`json:"([^"]+)"`', m.group(1))}


# 1. Verify LF line endings on all Unix scripts, patches, Go/C/Swift/plist/md/txt files
lf_exts = {".sh", ".patch", ".c", ".go", ".swift", ".plist", ".yml", ".py", ".md", ".txt"}
crlf_files = []
all_repo_files: list[pathlib.Path] = []
for p in ROOT.rglob("*"):
    if not p.is_file() or any(part in (".git", ".build", "build", "dist") for part in p.parts):
        continue
    all_repo_files.append(p)
    if p.suffix in lf_exts and b"\r\n" in p.read_bytes():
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

# 4. Validate wireguard-go minimal patch + real Go overlay files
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

# 7. Verify v7 symmetrical module boundaries & purity invariants
engine_sh = list((ROOT / "engine").glob("*.sh"))
check(not engine_sh, f"Legacy engine/*.sh scripts removed ({[p.name for p in engine_sh]})")
check(not (ROOT / "engine" / "wgkparse.swift").exists(), "Legacy duplicated engine/wgkparse.swift removed")
check(not (ROOT / "app" / "Sources" / "WGKumaEngineCore" / "Commands" / "TunnelCommands.swift").exists(),
      "Monolithic TunnelCommands.swift has been split into focused command files")
check(not (ROOT / "app" / "Sources" / "WGKumaApp" / "Services").exists(),
      "WGKumaApp Services migrated cleanly into WGKumaAppCore")

pkg_text = (ROOT / "app" / "Package.swift").read_text(encoding="utf-8")
check('"WGKumaAppCore"' in pkg_text and '"WGKumaAppTests"' in pkg_text,
      "Package.swift defines symmetrical WGKumaAppCore library and WGKumaAppTests suite")

core_forbidden_imports = []
for f in (ROOT / "app" / "Sources" / "WGKumaCore").rglob("*.swift"):
    txt = f.read_text(encoding="utf-8")
    for mod in ("Darwin", "AppKit", "SwiftUI", "IOKit"):
        if re.search(rf"^\s*import\s+{mod}\b", txt, re.MULTILINE):
            core_forbidden_imports.append(f"{f.relative_to(ROOT).as_posix()}: import {mod}")
check(not core_forbidden_imports,
      f"WGKumaCore has zero Darwin/AppKit/SwiftUI/IOKit imports ({core_forbidden_imports})")

appcore_swiftui_imports = []
for f in (ROOT / "app" / "Sources" / "WGKumaAppCore").rglob("*.swift"):
    txt = f.read_text(encoding="utf-8")
    if re.search(r"^\s*import\s+SwiftUI\b", txt, re.MULTILINE):
        appcore_swiftui_imports.append(f.relative_to(ROOT).as_posix())
check(not appcore_swiftui_imports,
      f"WGKumaAppCore has zero SwiftUI imports ({appcore_swiftui_imports})")

# 8. AI Context Window Budget Check: every non-test production source file <= MAX_PROD_FILE_LINES
oversized_files = []
for p in sorted(all_repo_files):
    rel = p.relative_to(ROOT).as_posix()
    if p.suffix not in {".swift", ".go", ".c"}:
        continue
    if rel.startswith("app/Tests/") or rel.endswith("_test.go") or rel == "app/Package.swift":
        continue
    loc = len(p.read_text(encoding="utf-8").splitlines())
    if loc > MAX_PROD_FILE_LINES:
        oversized_files.append(f"{rel} ({loc} lines > {MAX_PROD_FILE_LINES})")
check(not oversized_files,
      f"All production .swift/.go/.c files stay <= {MAX_PROD_FILE_LINES} lines ({oversized_files})")

# 9. Doc-to-Disk Verification: every source/script file cited in AGENTS.md exists on disk
agents_md = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
all_basenames = {p.name for p in all_repo_files}
doc_missing = []
for tok in re.findall(r"`([^`\n]+)`", agents_md):
    tok = tok.strip()
    if any(ch in tok for ch in (" ", "$", "<", ">", "*", "=", "(", ")")):
        continue
    if tok.startswith("/") or tok.startswith("~") or tok.startswith("."):
        continue
    if tok.endswith((".swift", ".go", ".c", ".sh", ".py", ".ps1", ".patch", ".txt")):
        if "/" in tok:
            if not (ROOT / tok).is_file() and not any(
                p.relative_to(ROOT).as_posix().endswith(tok) for p in all_repo_files
            ):
                doc_missing.append(tok)
        elif tok not in all_basenames:
            doc_missing.append(tok)
    elif tok.endswith("/") and (tok.startswith("app/") or tok.startswith("engine/") or tok.startswith("scripts/")):
        if not (ROOT / tok.rstrip("/")).is_dir():
            doc_missing.append(tok)
check(not doc_missing, f"Every file/directory cited in AGENTS.md exists on disk (missing: {doc_missing})")

# 10. Cross-Language Version & Security Invariant Parity (EngineConstants.swift <-> VERSION <-> wgk-run.c <-> PF)
constants_file = ROOT / "app" / "Sources" / "WGKumaCore" / "Protocol" / "EngineConstants.swift"
version_file = ROOT / "engine" / "VERSION"
wgk_run_file = ROOT / "engine" / "wgk-run.c"
pf_file = ROOT / "app" / "Sources" / "WGKumaEngineCore" / "Commands" / "RoutePFCommand.swift"

ct = constants_file.read_text(encoding="utf-8")
vt = version_file.read_text(encoding="utf-8").strip()
c_src = wgk_run_file.read_text(encoding="utf-8")
pt = pf_file.read_text(encoding="utf-8")

ver_m = re.search(r"engineVersion\s*=\s*(\d+)", ct)
gid_m = re.search(r"gidRange:\s*Range<Int>\s*=\s*(\d+)\.\.<(\d+)", ct)
pfx_m = re.search(r'groupPrefix\s*=\s*"([^"]+)"', ct)
len_m = re.search(r"groupNameLength\s*=\s*(\d+)", ct)

check(bool(ver_m) and ver_m.group(1) == vt,
      f"engine/VERSION ({vt}) matches EngineConstants.engineVersion ({ver_m.group(1) if ver_m else None})")
check("com.apple/wg-kuma" in ct and "/etc/sudoers.d/wg-kuma" in ct,
      "Dedicated PF anchor com.apple/wg-kuma and /etc/sudoers.d/wg-kuma configured in EngineConstants")
check("no state" in pt, "RoutePFCommand inbound tunnel return rule strictly uses 'no state'")

if gid_m and pfx_m and len_m:
    gid_lo, gid_hi = gid_m.group(1), gid_m.group(2)
    grp_pfx, grp_len = pfx_m.group(1), len_m.group(1)
    c_matches = (
        f"!= {grp_len}" in c_src
        and f'"{grp_pfx}"' in c_src
        and f"< {gid_lo}" in c_src
        and f">= {gid_hi}" in c_src
    )
    check(c_matches,
          f"engine/wgk-run.c group prefix ({grp_pfx}), length ({grp_len}), and GID bounds ({gid_lo}..<{gid_hi}) match EngineConstants.swift")
else:
    check(False, "Could not parse group/GID constants from EngineConstants.swift")

# 11. Cross-Language Go <-> Swift JSON Schema Parity (dnsd/proxy.go & resolver.go <-> EngineCore)
state_store_txt = (ROOT / "app" / "Sources" / "WGKumaEngineCore" / "State" / "EngineStateStore.swift").read_text(encoding="utf-8")
probe_txt = (ROOT / "app" / "Sources" / "WGKumaEngineCore" / "Commands" / "EngineContextAndProbe.swift").read_text(encoding="utf-8")
proxy_go_txt = (ROOT / "engine" / "dnsd" / "proxy.go").read_text(encoding="utf-8")
resolver_go_txt = (ROOT / "engine" / "dnsd" / "resolver.go").read_text(encoding="utf-8")

swift_proxy_keys = extract_swift_coding_keys(state_store_txt, "DNSDProxyConfig")
go_proxy_keys = extract_go_json_tags(proxy_go_txt, "ProxyConfig")
check(bool(swift_proxy_keys) and swift_proxy_keys == go_proxy_keys,
      f"Swift DNSDProxyConfig JSON keys match Go ProxyConfig ({sorted(swift_proxy_keys)})")

swift_resolve_keys = extract_swift_coding_keys(probe_txt, "DNSDResolveOutput")
go_resolve_keys = extract_go_json_tags(resolver_go_txt, "ResolveResult")
check(bool(swift_resolve_keys) and swift_resolve_keys == go_resolve_keys,
      f"Swift DNSDResolveOutput JSON keys match Go ResolveResult ({sorted(swift_resolve_keys)})")

if errors:
    print(f"\nVerification FAILED with {len(errors)} error(s).")
    sys.exit(1)
print("\nAll static & cross-language checks PASSED.")
