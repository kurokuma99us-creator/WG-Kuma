import Foundation
import Darwin
import WGKumaCore

public enum InstallCommands {
    /// Generates the least-privilege `/etc/sudoers.d/wg-kuma` content allowing ONLY the
    /// 9 runtime subcommands of `wgkuma-engine` (never `install`, `uninstall`, or `_watchdog`).
    public static func renderSudoers(forUser user: String, engineBinaryPath: String = EngineConstants.installedEngineBinary) -> String {
        let escapedBinary = engineBinaryPath.replacingOccurrences(of: " ", with: "\\ ")
        let entries = EngineConstants.allowedSudoSubcommands.map { "\(escapedBinary) \($0) *" }
        return """
        Cmnd_Alias WGKUMACMD = \(entries.joined(separator: ", "))
        \(user) ALL=(root) NOPASSWD: WGKUMACMD
        """
    }

    public static func install(
        sourceEngineDir: String,
        targetUser: String,
        ctx: EngineContext
    ) throws -> EngineInstallResponse {
        guard ctx.effectiveUID == 0 else {
            throw EngineCommandError(code: 1, tag: .permissionDenied, message: "install must run as root")
        }
        guard EngineValidators.isValidUsername(targetUser) else {
            throw EngineCommandError(code: 1, tag: .badUser, message: "invalid install user: \(targetUser)")
        }
        guard ctx.runner.run("/usr/bin/id", arguments: [targetUser]).exitCode == 0 else {
            throw EngineCommandError(code: 1, tag: .badUser, message: "no such user: \(targetUser)")
        }

        let versionPath = "\(sourceEngineDir)/VERSION"
        guard let versionRaw = try? String(contentsOfFile: versionPath, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
              let version = Int(versionRaw), version > 0 else {
            throw EngineCommandError(code: 1, tag: .badVersion, message: "missing or invalid engine VERSION")
        }

        let requiredRelative = [
            "wgk-run",
            "bin/wg",
            "bin/wireguard-go",
            "bin/wgkuma-dnsd",
            "bin/\(EngineConstants.engineBinaryName)"
        ]
        for rel in requiredRelative {
            guard ctx.fs.isExecutable("\(sourceEngineDir)/\(rel)") else {
                throw EngineCommandError(code: 1, tag: .missingBinary, message: "missing bundled engine component: \(rel)")
            }
        }

        let fm = FileManager.default
        try fm.createDirectory(atPath: ctx.paths.binDir, withIntermediateDirectories: true)
        try fm.createDirectory(atPath: ctx.paths.persistStateDir, withIntermediateDirectories: true)

        func copyBinary(_ src: String, to dst: String) throws {
            let tmp = "\(dst).new.\(getpid())"
            try? fm.removeItem(atPath: tmp)
            try fm.copyItem(atPath: src, toPath: tmp)
            if ctx.fs.requireRootOwnership { _ = chown(tmp, 0, 0) }
            _ = chmod(tmp, 0o755)
            guard rename(tmp, dst) == 0 else {
                try? fm.removeItem(atPath: tmp)
                throw EngineCommandError(code: 1, tag: .installFailed, message: "failed replacing \(dst)")
            }
        }

        try copyBinary("\(sourceEngineDir)/wgk-run", to: ctx.paths.wgkRunBinary)
        try copyBinary("\(sourceEngineDir)/bin/wg", to: ctx.paths.wgBinary)
        try copyBinary("\(sourceEngineDir)/bin/wireguard-go", to: ctx.paths.wireguardGoBinary)
        try copyBinary("\(sourceEngineDir)/bin/wgkuma-dnsd", to: ctx.paths.dnsdBinary)
        try copyBinary("\(sourceEngineDir)/bin/\(EngineConstants.engineBinaryName)", to: ctx.paths.engineBinary)

        let noticesSrc = "\(sourceEngineDir)/THIRD-PARTY-NOTICES.txt"
        if fm.fileExists(atPath: noticesSrc) {
            let noticesData = try Data(contentsOf: URL(fileURLWithPath: noticesSrc))
            try ctx.fs.atomicWrite(noticesData, to: "\(ctx.paths.engineDir)/THIRD-PARTY-NOTICES.txt", mode: 0o644, verifyParentSafeDir: false)
        }

        if ctx.fs.requireRootOwnership {
            _ = ctx.runner.run("/usr/sbin/chown", arguments: ["-R", "root:wheel", ctx.paths.installRoot])
        }
        _ = chmod(ctx.paths.installRoot, 0o755)
        _ = chmod(ctx.paths.engineDir, 0o755)
        _ = chmod(ctx.paths.binDir, 0o755)
        _ = chmod(ctx.paths.persistStateDir, 0o700)

        try ctx.fs.atomicWrite(Data("\(targetUser)\n".utf8), to: "\(ctx.paths.engineDir)/OWNER", mode: 0o644, verifyParentSafeDir: false)

        // Generate and validate sudoers via visudo -cf before atomic install at 0440 root:wheel.
        let sudoersContent = renderSudoers(forUser: targetUser, engineBinaryPath: ctx.paths.engineBinary) + "\n"
        let sudoTmp = try ctx.fs.createPrivateTempFile(prefix: "wgkuma-sudoers")
        defer { _ = unlink(sudoTmp) }
        try ctx.fs.writePrivateText(sudoersContent, to: sudoTmp, verifyParentSafeDir: false)

        let visudoRes = ctx.runner.run("/usr/sbin/visudo", arguments: ["-cf", sudoTmp])
        guard visudoRes.exitCode == 0 else {
            throw EngineCommandError(code: 1, tag: .visudoFailed, message: visudoRes.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        try ctx.fs.atomicWrite(Data(sudoersContent.utf8), to: ctx.paths.sudoersPath, mode: 0o440, verifyParentSafeDir: false)
        try ctx.fs.atomicWrite(Data("\(version)\n".utf8), to: "\(ctx.paths.engineDir)/VERSION", mode: 0o644, verifyParentSafeDir: false)

        return EngineInstallResponse(status: "installed", version: version, user: targetUser)
    }

    public static func uninstall(targetUser: String, ctx: EngineContext) throws -> EngineUninstallResponse {
        try EngineValidators.validateInvokingUser(targetUser, effectiveUID: ctx.effectiveUID, sudoUser: ctx.sudoUser, runner: ctx.runner)

        _ = try? SleepPolicyCommand.disable(user: targetUser, sleepIfClosed: false, force: false, ctx: ctx)
        _ = try? TunnelUpDownCommand.down(user: targetUser, ctx: ctx)
        _ = try? RoutePFCommand.execute(user: targetUser, request: EngineRouteRequest(), ctx: ctx)
        _ = ctx.runner.run("/sbin/pfctl", arguments: ["-o", "none", "-q", "-a", EngineConstants.pfAnchor, "-F", "all"])

        let pfState = ctx.store.loadPFState(for: targetUser)
        if let tok = pfState.pfToken, !tok.isEmpty, tok.allSatisfy(\.isNumber) {
            _ = ctx.runner.run("/sbin/pfctl", arguments: ["-X", tok])
        }

        let fm = FileManager.default
        for p in [
            ctx.paths.pfStateDir(targetUser),
            ctx.paths.userStateDir(targetUser),
            ctx.paths.opLockDir(targetUser),
            ctx.paths.groupLockDir(),
            ctx.paths.sleepStateDir(targetUser),
            ctx.paths.sleepLockDir(targetUser)
        ] {
            try? fm.removeItem(atPath: p)
        }
        _ = rmdir(ctx.paths.stateRoot)

        var removedGroups: [String] = []
        let groupsOut = ctx.runner.run("/usr/bin/dscl", arguments: [".", "-list", "/Groups", "PrimaryGroupID"])
        if groupsOut.exitCode == 0 {
            for line in groupsOut.stdout.components(separatedBy: .newlines) {
                let cols = line.split(whereSeparator: \.isWhitespace).map(String.init)
                if cols.count >= 2, AppRule.isValidGroupName(cols[0]),
                   let gid = Int(cols[1]), EngineConstants.gidRange.contains(gid) {
                    _ = ctx.runner.run("/usr/sbin/dseditgroup", arguments: ["-o", "delete", cols[0]])
                    removedGroups.append(cols[0])
                }
            }
        }

        try? fm.removeItem(atPath: ctx.paths.sudoersPath)
        try? fm.removeItem(atPath: ctx.paths.installRoot)

        return EngineUninstallResponse(status: "uninstalled", removedGroups: removedGroups)
    }
}
