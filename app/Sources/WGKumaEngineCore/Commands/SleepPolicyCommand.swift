import Foundation
import Darwin
import WGKumaCore

public enum SleepPolicyCommand {
    public static func getPowerSource(runner: CommandRunning) -> PowerSource {
        let out = runner.run("/usr/bin/pmset", arguments: ["-g", "ps"])
        let firstLine = out.stdout.components(separatedBy: .newlines).first ?? ""
        if firstLine.contains("'AC Power'") { return .ac }
        if firstLine.contains("'Battery Power'") { return .battery }
        return .unknown
    }

    public static func isSleepDisabled(runner: CommandRunning) -> Bool {
        let out = runner.run("/usr/bin/pmset", arguments: ["-g"])
        for line in out.stdout.components(separatedBy: .newlines) {
            let cols = line.split(whereSeparator: \.isWhitespace).map(String.init)
            if cols.count >= 2, cols[0] == "SleepDisabled" {
                return cols[1] == "1"
            }
        }
        return false
    }

    public static func isLidClosed(runner: CommandRunning) -> Bool {
        let out = runner.run("/usr/sbin/ioreg", arguments: ["-r", "-k", "AppleClamshellState", "-d", "1"])
        for line in out.stdout.components(separatedBy: .newlines) {
            guard line.contains("\"AppleClamshellState\""), let eq = line.firstIndex(of: "=") else { continue }
            let val = line[line.index(after: eq)...].trimmingCharacters(in: .whitespacesAndNewlines)
            return val == "Yes"
        }
        return false
    }

    public static func isManaged(user: String, ctx: EngineContext) -> Bool {
        ctx.fs.safeRootDir(ctx.paths.persistStateDir) && ctx.fs.safeStateFile(ctx.paths.sleepManagedMarker(user))
    }

    private static func writeManagedMarker(user: String, ctx: EngineContext) throws {
        var st = stat()
        guard lstat(ctx.paths.installRoot, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFDIR,
              (!ctx.fs.requireRootOwnership || st.st_uid == 0) else {
            throw EngineCommandError(code: 1, tag: .unsafeDirectory, message: "unsafe WG-Kuma install root")
        }
        try ctx.fs.ensureRootDir(ctx.paths.persistStateDir)
        try ctx.fs.writePrivateText("1\n", to: ctx.paths.sleepManagedMarker(user))
    }

    private static func clearManagedMarker(user: String, ctx: EngineContext) {
        if ctx.fs.safeRootDir(ctx.paths.persistStateDir) {
            ctx.fs.removeIfNotSymlink(ctx.paths.sleepManagedMarker(user))
        }
    }

    public static func stopWatchdog(user: String, ctx: EngineContext) {
        if let state = ctx.store.loadSleepState(for: user),
           ctx.inspector.isSleepWatchdogProcess(state.watchdogPID, user: user) {
            _ = kill(state.watchdogPID, SIGUSR1)
            for _ in 0..<20 {
                if !ctx.inspector.isSleepWatchdogProcess(state.watchdogPID, user: user) { break }
                ctx.clock.sleep(milliseconds: 50)
            }
            if ctx.inspector.isSleepWatchdogProcess(state.watchdogPID, user: user) {
                _ = kill(state.watchdogPID, SIGKILL)
            }
        }
        ctx.store.clearSleepStateDir(for: user)
    }

    private static func maybeSleepIfUnpluggedClosed(ctx: EngineContext) {
        let t0 = ctx.clock.nowUnix()
        ctx.clock.sleep(milliseconds: 1000)
        let t1 = ctx.clock.nowUnix()
        if (t1 - t0) <= 3 && getPowerSource(runner: ctx.runner) == .battery && isLidClosed(runner: ctx.runner) {
            _ = ctx.runner.run("/usr/bin/pmset", arguments: ["sleepnow"])
        }
    }

    public static func currentResponse(action: String, user: String, ctx: EngineContext) -> EngineSleepResponse {
        let wdRunning: Bool
        if let state = ctx.store.loadSleepState(for: user) {
            wdRunning = ctx.inspector.isSleepWatchdogProcess(state.watchdogPID, user: user)
        } else {
            wdRunning = false
        }
        return EngineSleepResponse(
            action: action,
            sleepDisabled: isSleepDisabled(runner: ctx.runner),
            managed: isManaged(user: user, ctx: ctx),
            powerSource: getPowerSource(runner: ctx.runner),
            lidClosed: isLidClosed(runner: ctx.runner),
            watchdogRunning: wdRunning
        )
    }

    public static func execute(user: String, request: EngineSleepRequest, ctx: EngineContext) throws -> EngineSleepResponse {
        switch request.action {
        case .status:
            return try status(user: user, ctx: ctx)
        case .enable:
            guard let pid = request.appPID, EngineValidators.isValidPID(pid) else {
                throw EngineCommandError(code: 1, tag: .badPID, message: "missing or invalid appPID for sleep-policy enable")
            }
            return try enable(user: user, appPID: pid, ctx: ctx)
        case .disable:
            return try disable(user: user, sleepIfClosed: request.sleepIfClosed, force: request.force, ctx: ctx)
        }
    }

    public static func status(user: String, ctx: EngineContext) throws -> EngineSleepResponse {
        try EngineValidators.validateInvokingUser(user, effectiveUID: ctx.effectiveUID, sudoUser: ctx.sudoUser, runner: ctx.runner)
        return currentResponse(action: "status", user: user, ctx: ctx)
    }

    public static func enable(user: String, appPID: Int32, ctx: EngineContext) throws -> EngineSleepResponse {
        try EngineValidators.validateInvokingUser(user, effectiveUID: ctx.effectiveUID, sudoUser: ctx.sudoUser, runner: ctx.runner)
        guard ctx.inspector.userOwnsPID(user: user, pid: appPID) else {
            throw EngineCommandError(code: 1, tag: .badPID, message: "target app process (\(appPID)) is not running or not owned by \(user)")
        }

        let lock = OperationLock(lockDir: ctx.paths.sleepLockDir(user), fs: ctx.fs, clock: ctx.clock)
        try lock.acquire(stateRoot: ctx.paths.stateRoot, retries: 20, retryDelayMs: 100)
        defer { lock.release() }

        let curPower = getPowerSource(runner: ctx.runner)
        if curPower != .ac {
            stopWatchdog(user: user, ctx: ctx)
            if isManaged(user: user, ctx: ctx) {
                _ = ctx.runner.run("/usr/bin/pmset", arguments: ["-a", "disablesleep", "0"])
                clearManagedMarker(user: user, ctx: ctx)
            }
            return currentResponse(action: "skipped_non_ac", user: user, ctx: ctx)
        }

        stopWatchdog(user: user, ctx: ctx)
        let pmRes = ctx.runner.run("/usr/bin/pmset", arguments: ["-a", "disablesleep", "1"])
        guard pmRes.exitCode == 0 else {
            throw EngineCommandError(code: 1, tag: .pmsetFailed, message: pmRes.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        try writeManagedMarker(user: user, ctx: ctx)

        let wdPID = try ctx.runner.spawnDetached(
            ctx.paths.engineBinary,
            arguments: ["sleep-policy", user, "_watchdog", "\(appPID)"],
            environment: nil
        )
        try ctx.store.saveSleepState(SleepRuntimeState(appPID: appPID, watchdogPID: wdPID), for: user)
        return currentResponse(action: "enabled", user: user, ctx: ctx)
    }

    public static func disable(
        user: String,
        sleepIfClosed: Bool,
        force: Bool,
        ctx: EngineContext
    ) throws -> EngineSleepResponse {
        try EngineValidators.validateInvokingUser(user, effectiveUID: ctx.effectiveUID, sudoUser: ctx.sudoUser, runner: ctx.runner)

        let lock = OperationLock(lockDir: ctx.paths.sleepLockDir(user), fs: ctx.fs, clock: ctx.clock)
        try lock.acquire(stateRoot: ctx.paths.stateRoot, retries: 20, retryDelayMs: 100)

        stopWatchdog(user: user, ctx: ctx)
        let wasManaged = isManaged(user: user, ctx: ctx)
        if wasManaged || force {
            let pmRes = ctx.runner.run("/usr/bin/pmset", arguments: ["-a", "disablesleep", "0"])
            guard pmRes.exitCode == 0 else {
                lock.release()
                throw EngineCommandError(code: 1, tag: .pmsetFailed, message: pmRes.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
            }
            clearManagedMarker(user: user, ctx: ctx)
        }
        ctx.store.clearSleepStateDir(for: user)
        lock.release()

        if sleepIfClosed && wasManaged {
            maybeSleepIfUnpluggedClosed(ctx: ctx)
        }
        return currentResponse(action: "disabled", user: user, ctx: ctx)
    }

    /// Internal root safety watchdog: monitors app PID and AC power every 4 seconds.
    /// Rejects invocation via non-root `sudo` (only direct root spawn from `enable` is allowed).
    public static func runWatchdog(user: String, appPID: Int32, ctx: EngineContext) throws {
        guard ctx.effectiveUID == 0, ctx.sudoUser == nil || ctx.sudoUser == "root" else {
            throw EngineCommandError(code: 1, tag: .permissionDenied, message: "_watchdog is internal root-only")
        }
        guard EngineValidators.isValidUsername(user), EngineValidators.isValidPID(appPID) else {
            throw EngineCommandError(code: 1, tag: .badArgument, message: "invalid watchdog args")
        }

        let stopSilent = ManagedAtomicFlag()
        let stopRevert = ManagedAtomicFlag()

        signal(SIGUSR1, SIG_IGN)
        signal(SIGTERM, SIG_IGN)
        signal(SIGHUP, SIG_IGN)
        signal(SIGINT, SIG_IGN)

        let sigQueue = DispatchQueue(label: "wg-kuma.watchdog.signals")
        let usr1Src = DispatchSource.makeSignalSource(signal: SIGUSR1, queue: sigQueue)
        usr1Src.setEventHandler { stopSilent.set() }
        usr1Src.resume()

        let termSources = [SIGTERM, SIGHUP, SIGINT].map { sig -> DispatchSourceSignal in
            let s = DispatchSource.makeSignalSource(signal: sig, queue: sigQueue)
            s.setEventHandler { stopRevert.set() }
            s.resume()
            return s
        }
        defer {
            usr1Src.cancel()
            termSources.forEach { $0.cancel() }
        }

        func revert(trigger: String) -> Bool {
            let lock = OperationLock(lockDir: ctx.paths.sleepLockDir(user), fs: ctx.fs, clock: ctx.clock)
            guard (try? lock.acquire(stateRoot: ctx.paths.stateRoot, retries: 20, retryDelayMs: 100)) != nil else {
                return false
            }
            guard isManaged(user: user, ctx: ctx) else {
                lock.release()
                return true
            }
            if trigger == "app-exited", ctx.inspector.userOwnsPID(user: user, pid: appPID) {
                lock.release()
                return false
            }
            if trigger == "non-ac", getPowerSource(runner: ctx.runner) == .ac {
                lock.release()
                return false
            }
            _ = ctx.runner.run("/usr/bin/pmset", arguments: ["-a", "disablesleep", "0"])
            clearManagedMarker(user: user, ctx: ctx)
            ctx.store.clearSleepStateDir(for: user)
            lock.release()
            if trigger == "non-ac" {
                maybeSleepIfUnpluggedClosed(ctx: ctx)
            }
            return true
        }

        while true {
            for _ in 0..<40 {
                if stopSilent.get() { return }
                if stopRevert.get() {
                    _ = revert(trigger: "shutdown")
                    return
                }
                ctx.clock.sleep(milliseconds: 100)
            }

            if !isManaged(user: user, ctx: ctx) { return }
            if let st = ctx.store.loadSleepState(for: user), st.watchdogPID != getpid() {
                return
            }
            if !ctx.inspector.userOwnsPID(user: user, pid: appPID) {
                if revert(trigger: "app-exited") { return }
                continue
            }
            if getPowerSource(runner: ctx.runner) != .ac {
                if revert(trigger: "non-ac") { return }
                continue
            }
        }
    }
}

private final class ManagedAtomicFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false

    func set() {
        lock.lock(); value = true; lock.unlock()
    }

    func get() -> Bool {
        lock.lock(); defer { lock.unlock() }; return value
    }
}
