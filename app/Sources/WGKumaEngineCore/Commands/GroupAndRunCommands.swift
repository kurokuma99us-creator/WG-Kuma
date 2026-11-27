import Foundation
import WGKumaCore

public enum GroupAndRunCommands {
    public static func ensureGroup(user: String, groupName: String, ctx: EngineContext) throws -> EngineGroupResponse {
        try EngineValidators.validateInvokingUser(user, effectiveUID: ctx.effectiveUID, sudoUser: ctx.sudoUser, runner: ctx.runner)
        guard AppRule.isValidGroupName(groupName) else {
            throw EngineCommandError(code: 1, tag: .badGroup, message: "invalid WG-Kuma group: \(groupName)")
        }

        let lock = OperationLock(lockDir: ctx.paths.groupLockDir(), fs: ctx.fs, clock: ctx.clock)
        try lock.acquire(stateRoot: ctx.paths.stateRoot, retries: 50, retryDelayMs: 100)
        defer { lock.release() }

        func parseGroupList() -> [(name: String, gid: Int)] {
            let out = ctx.runner.run("/usr/bin/dscl", arguments: [".", "-list", "/Groups", "PrimaryGroupID"])
            guard out.exitCode == 0 else { return [] }
            var rows: [(String, Int)] = []
            for line in out.stdout.components(separatedBy: .newlines) {
                let cols = line.split(whereSeparator: \.isWhitespace).map(String.init)
                if cols.count >= 2, let g = Int(cols[1]) {
                    rows.append((cols[0], g))
                }
            }
            return rows
        }

        func isUniqueGID(_ gid: Int, forName name: String) -> Bool {
            let matches = parseGroupList().filter { $0.gid == gid }
            return matches.count == 1 && matches[0].name == name
        }

        let readOut = ctx.runner.run("/usr/bin/dscl", arguments: [".", "-read", "/Groups/\(groupName)", "PrimaryGroupID"])
        let readCols = readOut.stdout.split(whereSeparator: \.isWhitespace).map(String.init)
        if readOut.exitCode == 0, readCols.count >= 2, let existingGID = Int(readCols[1]) {
            guard EngineConstants.gidRange.contains(existingGID) else {
                throw EngineCommandError(code: 1, tag: .badGroup, message: "existing gid outside WG-Kuma range")
            }
            guard isUniqueGID(existingGID, forName: groupName) else {
                throw EngineCommandError(code: 1, tag: .gidCollision, message: "WG-Kuma gid collides with another group")
            }
            return EngineGroupResponse(groupName: groupName, gid: existingGID)
        }

        let usedInRange = parseGroupList()
            .map(\.gid)
            .filter { EngineConstants.gidRange.contains($0) }
        let nextGID = (usedInRange.max() ?? (EngineConstants.gidRange.lowerBound - 1)) + 1
        guard EngineConstants.gidRange.contains(nextGID) else {
            throw EngineCommandError(code: 1, tag: .gidFull, message: "WG-Kuma group range is full")
        }

        let createRes = ctx.runner.run("/usr/sbin/dseditgroup", arguments: [
            "-o", "create", "-i", "\(nextGID)", "-r", "WG-Kuma app split group", groupName
        ])
        guard createRes.exitCode == 0 else {
            throw EngineCommandError(code: 1, tag: .groupOperationFailed, message: createRes.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
        }

        let verifyOut = ctx.runner.run("/usr/bin/dscl", arguments: [".", "-read", "/Groups/\(groupName)", "PrimaryGroupID"])
        let verifyCols = verifyOut.stdout.split(whereSeparator: \.isWhitespace).map(String.init)
        guard verifyOut.exitCode == 0, verifyCols.count >= 2,
              let createdGID = Int(verifyCols[1]), createdGID == nextGID,
              isUniqueGID(nextGID, forName: groupName) else {
            throw EngineCommandError(code: 1, tag: .groupOperationFailed, message: "created WG-Kuma group id could not be verified")
        }
        return EngineGroupResponse(groupName: groupName, gid: nextGID)
    }

    public static func runApp(user: String, request: EngineLaunchRequest, ctx: EngineContext) throws -> EngineLaunchResponse {
        try EngineValidators.validateInvokingUser(user, effectiveUID: ctx.effectiveUID, sudoUser: ctx.sudoUser, runner: ctx.runner)
        guard AppRule.isValidGroupName(request.groupName) else {
            throw EngineCommandError(code: 1, tag: .badGroup, message: "invalid WG-Kuma group: \(request.groupName)")
        }
        guard ctx.fs.isExecutable(ctx.paths.wgkRunBinary) else {
            throw EngineCommandError(code: 1, tag: .missingBinary, message: "wgk-run missing from engine")
        }

        var binaryPath = request.targetPath
        let isDir = ctx.runner.run("/usr/bin/sudo", arguments: ["-u", user, "/bin/test", "-d", request.targetPath]).exitCode == 0
        if isDir && request.targetPath.hasSuffix(".app") {
            let exeRes = ctx.runner.run("/usr/bin/sudo", arguments: [
                "-u", user, "/usr/bin/defaults", "read", "\(request.targetPath)/Contents/Info", "CFBundleExecutable"
            ])
            let exe = exeRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            guard exeRes.exitCode == 0,
                  !exe.isEmpty, exe != ".", exe != "..",
                  !exe.contains("/"), !exe.contains("\\"), !exe.contains("\n"), !exe.contains("\r") else {
                throw EngineCommandError(code: 1, tag: .badBundle, message: "cannot read app bundle executable safely")
            }
            binaryPath = "\(request.targetPath)/Contents/MacOS/\(exe)"
        }

        let execCheck = ctx.runner.run("/usr/bin/sudo", arguments: ["-u", user, "/bin/test", "-x", binaryPath])
        guard execCheck.exitCode == 0 else {
            throw EngineCommandError(code: 1, tag: .notExecutable, message: "target is not executable by \(user): \(binaryPath)")
        }

        let pid = try ctx.runner.spawnDetached(
            ctx.paths.wgkRunBinary,
            arguments: [user, request.groupName, binaryPath] + request.extraArgs,
            environment: nil
        )
        return EngineLaunchResponse(pid: pid, binaryPath: binaryPath)
    }
}
