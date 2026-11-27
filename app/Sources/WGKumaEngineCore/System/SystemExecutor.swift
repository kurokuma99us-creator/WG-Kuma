import Foundation
import Darwin

public struct ExecResult: Equatable, Sendable {
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String

    public init(exitCode: Int32, stdout: String = "", stderr: String = "") {
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
    }
}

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

/// Safe POSIX subprocess runner with concurrent stdout/stderr draining (no pipe deadlock)
/// and detached daemon spawning via `posix_spawn` + `/dev/null` fd actions + `POSIX_SPAWN_CLOEXEC_DEFAULT`.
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
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = arguments

        var env = Self.baseEnvironment
        if let extra = environment {
            for (k, v) in extra { env[k] = v }
        }
        proc.environment = env

        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        var inPipe: Pipe?
        if stdin != nil {
            let p = Pipe()
            proc.standardInput = p
            inPipe = p
        } else {
            proc.standardInput = FileHandle.nullDevice
        }

        do {
            try proc.run()
        } catch {
            return ExecResult(exitCode: 127, stdout: "", stderr: error.localizedDescription)
        }

        if let stdin, let inPipe {
            if let data = stdin.data(using: .utf8) {
                inPipe.fileHandleForWriting.write(data)
            }
            try? inPipe.fileHandleForWriting.close()
        }

        // Drain stdout & stderr concurrently so large output on either pipe can never deadlock.
        let group = DispatchGroup()
        let lock = NSLock()
        var outData = Data()
        var errData = Data()

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let d = outPipe.fileHandleForReading.readDataToEndOfFile()
            lock.lock(); outData = d; lock.unlock()
            group.leave()
        }

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let d = errPipe.fileHandleForReading.readDataToEndOfFile()
            lock.lock(); errData = d; lock.unlock()
            group.leave()
        }

        group.wait()
        proc.waitUntilExit()

        let stdout = String(data: outData, encoding: .utf8) ?? ""
        let stderr = String(data: errData, encoding: .utf8) ?? ""
        return ExecResult(exitCode: proc.terminationStatus, stdout: stdout, stderr: stderr)
    }

    public func spawnDetached(
        _ executable: String,
        arguments: [String],
        environment: [String: String]?
    ) throws -> Int32 {
        // Wrap via /usr/bin/nohup so SIGHUP is ignored before exec, while posix_spawn
        // closes inherited pipes (POSIX_SPAWN_CLOEXEC_DEFAULT) and binds fds 0/1/2 to /dev/null.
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
            throw EngineCommandError(code: 1, tag: "SPAWN_ERROR", message: "posix_spawn failed: \(String(cString: strerror(rc)))")
        }
        return childPID
    }
}
