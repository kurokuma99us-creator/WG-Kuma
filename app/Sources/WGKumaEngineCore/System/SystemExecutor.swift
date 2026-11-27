import Foundation
import Darwin
import WGKumaCore

public typealias ExecResult = SubprocessOutput

public protocol CommandRunning: Sendable {
    func run(
        _ executable: String,
        arguments: [String],
        stdin: String?,
        environment: [String: String]?
    ) -> ExecResult

    func spawnDetached(
        _ executable: String,
        arguments: [String],
        environment: [String: String]?
    ) throws -> Int32
}

public extension CommandRunning {
    func run(_ executable: String, arguments: [String] = []) -> ExecResult {
        run(executable, arguments: arguments, stdin: nil, environment: nil)
    }

    func run(_ executable: String, arguments: [String], stdin: String?) -> ExecResult {
        run(executable, arguments: arguments, stdin: stdin, environment: nil)
    }
}

public protocol EngineClock: Sendable {
    func nowUnix() -> Int64
    func sleep(milliseconds: Int)
}

public protocol ProcessSignaling: Sendable {
    func isAlive(_ pid: Int32) -> Bool
    @discardableResult
    func sendSignal(_ sig: Int32, to pid: Int32) -> Bool
}

public struct PosixProcessSignaler: ProcessSignaling {
    public init() {}

    public func isAlive(_ pid: Int32) -> Bool {
        Darwin.kill(pid, 0) == 0
    }

    @discardableResult
    public func sendSignal(_ sig: Int32, to pid: Int32) -> Bool {
        Darwin.kill(pid, sig) == 0
    }
}

public struct SystemClock: EngineClock {
    public init() {}

    public func nowUnix() -> Int64 {
        Int64(Date().timeIntervalSince1970)
    }

    public func sleep(milliseconds: Int) {
        guard milliseconds > 0 else { return }
        usleep(useconds_t(milliseconds) * 1000)
    }
}

/// Safe POSIX subprocess runner delegating synchronous execution to `WGKumaCore.SubprocessRunner`
/// and spawning detached daemons via `posix_spawn` + `/dev/null` fd actions + `POSIX_SPAWN_CLOEXEC_DEFAULT`.
public final class PosixCommandRunner: CommandRunning, Sendable {
    public init() {}

    private static let baseEnvironment: [String: String] = [
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "LC_ALL": "C"
    ]

    public func run(
        _ executable: String,
        arguments: [String],
        stdin: String?,
        environment: [String: String]?
    ) -> ExecResult {
        var env = Self.baseEnvironment
        if let extra = environment {
            for (k, v) in extra { env[k] = v }
        }
        do {
            return try SubprocessRunner.runSync(
                executable: executable,
                arguments: arguments,
                stdin: stdin,
                environment: env
            )
        } catch {
            return ExecResult(exitCode: 127, stdout: "", stderr: error.localizedDescription)
        }
    }

    public func spawnDetached(
        _ executable: String,
        arguments: [String],
        environment: [String: String]?
    ) throws -> Int32 {
        let argvStrings = ["/usr/bin/nohup", executable] + arguments
        var env = Self.baseEnvironment
        if let extra = environment {
            for (k, v) in extra { env[k] = v }
        }
        let envStrings = env.map { "\($0.key)=\($0.value)" }

        var fileActions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&fileActions)
        defer { posix_spawn_file_actions_destroy(&fileActions) }
        posix_spawn_file_actions_addopen(&fileActions, STDIN_FILENO, "/dev/null", O_RDONLY, 0)
        posix_spawn_file_actions_addopen(&fileActions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0)
        posix_spawn_file_actions_addopen(&fileActions, STDERR_FILENO, "/dev/null", O_WRONLY, 0)

        var attrs: posix_spawnattr_t?
        posix_spawnattr_init(&attrs)
        defer { posix_spawnattr_destroy(&attrs) }
        var flags: Int16 = Int16(POSIX_SPAWN_CLOEXEC_DEFAULT)
        #if os(macOS)
        flags |= Int16(POSIX_SPAWN_SETSID)
        #endif
        posix_spawnattr_setflags(&attrs, flags)

        let cArgs = argvStrings.map { strdup($0) } + [nil]
        let cEnv = envStrings.map { strdup($0) } + [nil]
        defer {
            for p in cArgs { if let p { free(p) } }
            for p in cEnv { if let p { free(p) } }
        }

        var childPID: pid_t = 0
        let rc = posix_spawn(&childPID, "/usr/bin/nohup", &fileActions, &attrs, cArgs, cEnv)
        guard rc == 0 else {
            throw EngineCommandError(code: 1, tag: .spawnFailed, message: "posix_spawn failed: \(String(cString: strerror(rc)))")
        }
        return childPID
    }
}
