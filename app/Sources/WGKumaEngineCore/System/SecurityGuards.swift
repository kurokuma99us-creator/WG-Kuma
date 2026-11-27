import Foundation
import Darwin
import WGKumaCore

public struct EngineCommandError: Error, LocalizedError, Equatable, Sendable {
    public let code: Int32
    public let tag: EngineErrorTag
    public let message: String

    public init(code: Int32 = 1, tag: EngineErrorTag = .internalError, message: String) {
        self.code = code
        self.tag = tag
        self.message = message
    }

    public func toPayload() -> EngineErrorPayload {
        EngineErrorPayload(code: code, tag: tag, message: message)
    }

    public var errorDescription: String? {
        "\(tag.rawValue): \(message)"
    }
}

public struct EnginePaths: Sendable {
    public let engineDir: String
    public let stateRoot: String
    public let persistStateDir: String
    public let installRoot: String
    public let sudoersPath: String
    public let wireguardRunDir: String
    public let resolverDir: String

    public init(
        engineDir: String = EngineConstants.installedEngineDir,
        stateRoot: String = EngineConstants.stateRoot,
        persistStateDir: String = EngineConstants.persistStateDir,
        installRoot: String = EngineConstants.installRoot,
        sudoersPath: String = EngineConstants.sudoersPath,
        wireguardRunDir: String = "/var/run/wireguard",
        resolverDir: String = "/etc/resolver"
    ) {
        self.engineDir = engineDir
        self.stateRoot = stateRoot
        self.persistStateDir = persistStateDir
        self.installRoot = installRoot
        self.sudoersPath = sudoersPath
        self.wireguardRunDir = wireguardRunDir
        self.resolverDir = resolverDir
    }

    public var binDir: String { "\(engineDir)/bin" }
    public var wgBinary: String { "\(binDir)/wg" }
    public var wireguardGoBinary: String { "\(binDir)/wireguard-go" }
    public var dnsdBinary: String { "\(binDir)/wgkuma-dnsd" }
    public var engineBinary: String { "\(binDir)/\(EngineConstants.engineBinaryName)" }
    public var wgkRunBinary: String { "\(engineDir)/wgk-run" }

    public func userStateDir(_ user: String) -> String { "\(stateRoot)/\(user)" }
    public func userStateFile(_ user: String) -> String { "\(userStateDir(user))/state.json" }
    public func userDNSDConfigFile(_ user: String) -> String { "\(userStateDir(user))/dnsd.json" }
    public func opLockDir(_ user: String) -> String { "\(stateRoot)/.lock-\(user)" }
    public func pfStateDir(_ user: String) -> String { "\(stateRoot)/.pf-\(user)" }
    public func pfStateFile(_ user: String) -> String { "\(pfStateDir(user))/pf-state.json" }
    public func sleepStateDir(_ user: String) -> String { "\(stateRoot)/.sleep-\(user)" }
    public func sleepStateFile(_ user: String) -> String { "\(sleepStateDir(user))/sleep-state.json" }
    public func sleepLockDir(_ user: String) -> String { "\(stateRoot)/.sleep-lock-\(user)" }
    public func groupLockDir() -> String { "\(stateRoot)/.group-lock" }
    public func sleepManagedMarker(_ user: String) -> String { "\(persistStateDir)/sleep-managed-\(user)" }
    public func wireguardSocket(_ interfaceName: String) -> String { "\(wireguardRunDir)/\(interfaceName).sock" }
    public func resolverFile(_ domain: String) -> String { "\(resolverDir)/\(domain)" }
}

public enum EngineValidators {
    public static func isValidUsername(_ value: String) -> Bool {
        guard !value.isEmpty, value != "root" else { return false }
        return value.utf8.allSatisfy {
            ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) ||
            ($0 >= 97 && $0 <= 122) || $0 == 46 || $0 == 95 || $0 == 45
        }
    }

    public static func isValidProfileId(_ value: String) -> Bool {
        guard !value.isEmpty, value.count <= 64, value != ".", value != ".." else { return false }
        return value.utf8.allSatisfy {
            ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) ||
            ($0 >= 97 && $0 <= 122) || $0 == 46 || $0 == 95 || $0 == 45
        }
    }

    public static func isValidUtunInterface(_ value: String) -> Bool {
        guard value.hasPrefix("utun") else { return false }
        let suffix = value.dropFirst(4)
        return !suffix.isEmpty && suffix.allSatisfy(\.isNumber)
    }

    public static func isValidPhysicalInterface(_ value: String) -> Bool {
        if value.hasPrefix("en") {
            let suffix = value.dropFirst(2)
            return !suffix.isEmpty && suffix.allSatisfy(\.isNumber)
        }
        if value.hasPrefix("bridge") {
            let suffix = value.dropFirst(6)
            return !suffix.isEmpty && suffix.allSatisfy(\.isNumber)
        }
        return false
    }

    public static func isValidPID(_ pid: Int32) -> Bool {
        pid > 1
    }

    public static func isValidDomain(_ value: String) -> Bool {
        guard !value.isEmpty, value.count <= 253,
              !value.hasPrefix("."), !value.hasSuffix("."), !value.contains("..") else {
            return false
        }
        return value.utf8.allSatisfy {
            ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) ||
            ($0 >= 97 && $0 <= 122) || $0 == 46 || $0 == 45
        }
    }

    public static func validateInvokingUser(
        _ targetUser: String,
        effectiveUID: uid_t,
        sudoUser: String?,
        runner: CommandRunning
    ) throws {
        guard effectiveUID == 0 else {
            throw EngineCommandError(code: 1, tag: .permissionDenied, message: "must run as root")
        }
        guard isValidUsername(targetUser) else {
            throw EngineCommandError(code: 1, tag: .badUser, message: "invalid target user: \(targetUser)")
        }
        let idCheck = runner.run("/usr/bin/id", arguments: [targetUser])
        guard idCheck.exitCode == 0 else {
            throw EngineCommandError(code: 1, tag: .badUser, message: "no such user: \(targetUser)")
        }
        if let sudoUser, !sudoUser.isEmpty, sudoUser != "root", targetUser != sudoUser {
            throw EngineCommandError(
                code: 1,
                tag: .permissionDenied,
                message: "refusing: asked to act for '\(targetUser)' but invoked by '\(sudoUser)'"
            )
        }
    }
}

/// Root-owned filesystem safety helpers enforcing non-symlink checks, strict permissions,
/// injectable executable checks, and atomic write-then-rename semantics.
public struct RootFileSystem: Sendable {
    public let requireRootOwnership: Bool
    private let executableChecker: @Sendable (String) -> Bool

    public init(
        requireRootOwnership: Bool = true,
        executableChecker: @escaping @Sendable (String) -> Bool = { FileManager.default.isExecutableFile(atPath: $0) }
    ) {
        self.requireRootOwnership = requireRootOwnership
        self.executableChecker = executableChecker
    }

    public func isExecutable(_ path: String) -> Bool {
        executableChecker(path)
    }

    public func isSymlink(_ path: String) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFLNK
    }

    public func pathExistsOrSymlink(_ path: String) -> Bool {
        var st = stat()
        return lstat(path, &st) == 0
    }

    public func safeRootDir(_ path: String) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        guard (st.st_mode & S_IFMT) == S_IFDIR else { return false }
        if requireRootOwnership {
            guard st.st_uid == 0, st.st_gid == 0 else { return false }
        }
        return (st.st_mode & 0o777) == 0o700
    }

    public func safeStateFile(_ path: String) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        guard (st.st_mode & S_IFMT) == S_IFREG else { return false }
        if requireRootOwnership {
            guard st.st_uid == 0, st.st_gid == 0 else { return false }
        }
        return (st.st_mode & 0o777) == 0o600
    }

    public func safeRootSocket(_ path: String) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        guard (st.st_mode & S_IFMT) == S_IFSOCK else { return false }
        if requireRootOwnership {
            guard st.st_uid == 0 else { return false }
        }
        return true
    }

    public func ensurePublicDir(_ path: String, mode: mode_t = 0o755) {
        guard !isSymlink(path) else { return }
        try? FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true)
        _ = chmod(path, mode)
    }

    public func ensureRootDir(_ path: String) throws {
        guard !isSymlink(path) else {
            throw EngineCommandError(code: 1, tag: .unsafeDirectory, message: "symlink not allowed at \(path)")
        }
        var st = stat()
        if lstat(path, &st) != 0 {
            if mkdir(path, 0o700) != 0 && errno != EEXIST {
                throw EngineCommandError(code: 1, tag: .fileOperationFailed, message: "cannot create directory \(path)")
            }
            guard lstat(path, &st) == 0 else {
                throw EngineCommandError(code: 1, tag: .unsafeDirectory, message: "cannot stat \(path)")
            }
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            throw EngineCommandError(code: 1, tag: .unsafeDirectory, message: "expected directory at \(path)")
        }
        if requireRootOwnership {
            guard st.st_uid == 0 else {
                throw EngineCommandError(code: 1, tag: .unsafeDirectory, message: "directory not owned by root: \(path)")
            }
            _ = chown(path, 0, 0)
        }
        guard chmod(path, 0o700) == 0 else {
            throw EngineCommandError(code: 1, tag: .fileOperationFailed, message: "cannot chmod 0700 \(path)")
        }
    }

    public func atomicWrite(_ data: Data, to path: String, mode: mode_t = 0o600, verifyParentSafeDir: Bool = true) throws {
        let dir = (path as NSString).deletingLastPathComponent
        let base = (path as NSString).lastPathComponent
        if verifyParentSafeDir {
            guard safeRootDir(dir) else {
                throw EngineCommandError(code: 1, tag: .unsafeDirectory, message: "unsafe parent directory for \(path)")
            }
        }
        let template = "\(dir)/.\(base).XXXXXX"
        var buf = Array(template.utf8CString)
        let fd = buf.withUnsafeMutableBufferPointer { mkstemp($0.baseAddress) }
        guard fd >= 0 else {
            throw EngineCommandError(code: 1, tag: .fileOperationFailed, message: "mkstemp failed in \(dir)")
        }
        let tmpPath = String(cString: buf)
        var renamed = false
        defer {
            if !renamed { _ = unlink(tmpPath) }
        }

        let bytes = Array(data)
        var written = 0
        while written < bytes.count {
            let n = bytes.withUnsafeBytes { raw -> Int in
                guard let basePtr = raw.baseAddress else { return -1 }
                return Darwin.write(fd, basePtr.advanced(by: written), bytes.count - written)
            }
            guard n > 0 else {
                close(fd)
                throw EngineCommandError(code: 1, tag: .fileOperationFailed, message: "write failed for \(path)")
            }
            written += n
        }
        guard fchmod(fd, mode) == 0 else {
            close(fd)
            throw EngineCommandError(code: 1, tag: .fileOperationFailed, message: "fchmod failed for \(path)")
        }
        if requireRootOwnership {
            _ = fchown(fd, 0, 0)
        }
        close(fd)

        guard rename(tmpPath, path) == 0 else {
            throw EngineCommandError(code: 1, tag: .fileOperationFailed, message: "atomic rename failed for \(path)")
        }
        renamed = true
    }

    public func writePrivateText(_ text: String, to path: String, verifyParentSafeDir: Bool = true) throws {
        try atomicWrite(Data(text.utf8), to: path, mode: 0o600, verifyParentSafeDir: verifyParentSafeDir)
    }

    public func createPrivateTempFile(prefix: String, in directory: String = "/tmp") throws -> String {
        let template = "\(directory)/.\(prefix).XXXXXX"
        var buf = Array(template.utf8CString)
        let fd = buf.withUnsafeMutableBufferPointer { mkstemp($0.baseAddress) }
        guard fd >= 0 else {
            throw EngineCommandError(code: 1, tag: .fileOperationFailed, message: "mkstemp failed for \(prefix)")
        }
        _ = fchmod(fd, 0o600)
        if requireRootOwnership {
            _ = fchown(fd, 0, 0)
        }
        close(fd)
        return String(cString: buf)
    }

    public func readPrivateFile(_ path: String) -> Data? {
        guard safeStateFile(path) else { return nil }
        return FileManager.default.contents(atPath: path)
    }

    public func removeIfNotSymlink(_ path: String) {
        if pathExistsOrSymlink(path) && !isSymlink(path) {
            _ = unlink(path)
        }
    }

    public func removeEmptyDir(_ path: String) {
        _ = rmdir(path)
    }
}

/// Atomic directory-based operation lock with stale PID eviction and 30s startup grace window.
public final class OperationLock: @unchecked Sendable {
    private let lockDir: String
    private let fs: RootFileSystem
    private let clock: EngineClock
    private var held = false

    public init(lockDir: String, fs: RootFileSystem, clock: EngineClock) {
        self.lockDir = lockDir
        self.fs = fs
        self.clock = clock
    }

    public func acquire(stateRoot: String, retries: Int = 0, retryDelayMs: Int = 100) throws {
        try fs.ensureRootDir(stateRoot)
        var attempt = 0
        while true {
            do {
                try acquireOnce()
                return
            } catch let err as EngineCommandError where err.tag == .busy && attempt < retries {
                attempt += 1
                clock.sleep(milliseconds: retryDelayMs)
            }
        }
    }

    private func acquireOnce() throws {
        if mkdir(lockDir, 0o700) != 0 {
            guard fs.safeRootDir(lockDir) else {
                throw EngineCommandError(code: 1, tag: .unsafeLock, message: "unsafe WG-Kuma operation lock")
            }
            let pidFile = "\(lockDir)/pid"
            if let data = fs.readPrivateFile(pidFile),
               let raw = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
               let pid = Int32(raw), EngineValidators.isValidPID(pid), kill(pid, 0) == 0 {
                throw EngineCommandError(code: 9, tag: .busy, message: "another WG-Kuma operation is running")
            } else if fs.pathExistsOrSymlink(pidFile) && !fs.safeStateFile(pidFile) {
                throw EngineCommandError(code: 1, tag: .unsafeLock, message: "unsafe WG-Kuma operation lock state")
            } else if !fs.pathExistsOrSymlink(pidFile) {
                var st = stat()
                if lstat(lockDir, &st) == 0 {
                    let mtime = Int64(st.st_mtimespec.tv_sec)
                    let now = clock.nowUnix()
                    if mtime > 0 && (now - mtime) < 30 {
                        throw EngineCommandError(code: 9, tag: .busy, message: "another WG-Kuma operation is starting")
                    }
                }
            }
            _ = unlink(pidFile)
            guard rmdir(lockDir) == 0, mkdir(lockDir, 0o700) == 0 else {
                throw EngineCommandError(code: 9, tag: .busy, message: "another WG-Kuma operation is running")
            }
        }
        held = true
        if fs.requireRootOwnership {
            _ = chown(lockDir, 0, 0)
        }
        _ = chmod(lockDir, 0o700)
        let myPID = "\(getpid())\n"
        try fs.writePrivateText(myPID, to: "\(lockDir)/pid")
    }

    public func release() {
        guard held else { return }
        defer { held = false }
        guard fs.safeRootDir(lockDir) else { return }
        let pidFile = "\(lockDir)/pid"
        if let data = fs.readPrivateFile(pidFile),
           let raw = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
           raw == "\(getpid())" {
            _ = unlink(pidFile)
            _ = rmdir(lockDir)
        } else if !fs.pathExistsOrSymlink(pidFile) {
            _ = rmdir(lockDir)
        }
    }

    deinit {
        release()
    }
}

public struct ProcessInspector: Sendable {
    public let runner: CommandRunning
    public let paths: EnginePaths
    public let clock: EngineClock
    public let signaler: ProcessSignaling

    public init(
        runner: CommandRunning,
        paths: EnginePaths,
        clock: EngineClock,
        signaler: ProcessSignaling = PosixProcessSignaler()
    ) {
        self.runner = runner
        self.paths = paths
        self.clock = clock
        self.signaler = signaler
    }

    public func rootProcessMatchesPrefix(_ pid: Int32, prefix: String) -> Bool {
        guard EngineValidators.isValidPID(pid), signaler.isAlive(pid) else { return false }
        let uidOut = runner.run("/bin/ps", arguments: ["-ww", "-p", "\(pid)", "-o", "uid="])
        guard uidOut.exitCode == 0, uidOut.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == "0" else {
            return false
        }
        let cmdOut = runner.run("/bin/ps", arguments: ["-ww", "-p", "\(pid)", "-o", "command="])
        guard cmdOut.exitCode == 0 else { return false }
        let cmd = cmdOut.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        return cmd.hasPrefix(prefix)
    }

    public func isWireGuardProcess(_ pid: Int32) -> Bool {
        guard EngineValidators.isValidPID(pid), signaler.isAlive(pid) else { return false }
        let uidOut = runner.run("/bin/ps", arguments: ["-ww", "-p", "\(pid)", "-o", "uid="])
        guard uidOut.exitCode == 0, uidOut.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == "0" else {
            return false
        }
        let cmdOut = runner.run("/bin/ps", arguments: ["-ww", "-p", "\(pid)", "-o", "command="])
        guard cmdOut.exitCode == 0 else { return false }
        return cmdOut.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == "\(paths.wireguardGoBinary) -f utun"
    }

    public func isDNSDProcess(_ pid: Int32) -> Bool {
        rootProcessMatchesPrefix(pid, prefix: "\(paths.dnsdBinary) proxy ")
    }

    public func isSleepWatchdogProcess(_ pid: Int32, user: String) -> Bool {
        rootProcessMatchesPrefix(pid, prefix: "\(paths.engineBinary) sleep-policy \(user) _watchdog ")
    }

    public func userOwnsPID(user: String, pid: Int32) -> Bool {
        guard EngineValidators.isValidPID(pid), signaler.isAlive(pid) else { return false }
        let expected = runner.run("/usr/bin/id", arguments: ["-u", user])
        guard expected.exitCode == 0 else { return false }
        let expectedUID = expected.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !expectedUID.isEmpty else { return false }
        let actual = runner.run("/bin/ps", arguments: ["-p", "\(pid)", "-o", "uid="])
        guard actual.exitCode == 0 else { return false }
        return actual.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == expectedUID
    }

    @discardableResult
    public func stopVerifiedProcess(_ pid: Int32, matcher: (Int32) -> Bool) -> Bool {
        guard matcher(pid) else { return true }
        signaler.sendSignal(SIGTERM, to: pid)
        for _ in 0..<30 {
            if !matcher(pid) { return true }
            clock.sleep(milliseconds: 100)
        }
        if matcher(pid) {
            signaler.sendSignal(SIGKILL, to: pid)
            for _ in 0..<20 {
                if !matcher(pid) { return true }
                clock.sleep(milliseconds: 100)
            }
        }
        return !matcher(pid)
    }
}
