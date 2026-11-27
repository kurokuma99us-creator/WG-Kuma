import Foundation
import Testing
@testable import WGKumaCore
@testable import WGKumaEngineCore

final class MockCommandRunner: CommandRunning, @unchecked Sendable {
    struct Call: Equatable {
        let executable: String
        let arguments: [String]
        let stdin: String?
    }

    private let lock = NSLock()
    private var _calls: [Call] = []
    private let handler: (String, [String], String?, [String: String]?) -> ExecResult
    private let spawnHandler: (String, [String], [String: String]?) throws -> Int32

    var calls: [Call] {
        lock.lock(); defer { lock.unlock() }; return _calls
    }

    init(
        spawnPID: Int32 = 99999,
        spawnHandler: ((String, [String], [String: String]?) throws -> Int32)? = nil,
        handler: @escaping (String, [String], String?) -> ExecResult
    ) {
        self.handler = { exe, args, stdin, _ in handler(exe, args, stdin) }
        self.spawnHandler = spawnHandler ?? { _, _, _ in spawnPID }
    }

    func run(_ executable: String, arguments: [String], stdin: String?, environment: [String: String]?) -> ExecResult {
        lock.lock(); _calls.append(Call(executable: executable, arguments: arguments, stdin: stdin)); lock.unlock()
        return handler(executable, arguments, stdin, environment)
    }

    func spawnDetached(_ executable: String, arguments: [String], environment: [String: String]?) throws -> Int32 {
        lock.lock(); _calls.append(Call(executable: executable, arguments: arguments, stdin: nil)); lock.unlock()
        return try spawnHandler(executable, arguments, environment)
    }
}

struct FakeClock: EngineClock {
    let now: Int64 = 1_760_000_000
    func nowUnix() -> Int64 { now }
    func sleep(milliseconds: Int) {}
}

@Suite("EngineCommandsOrchestration")
struct EngineCommandsTests {
    @Test("validateInvokingUser rejects non-root and mismatched SUDO_USER")
    func rejectsUnauthorizedCaller() {
        let runner = MockCommandRunner { _, _, _ in ExecResult(exitCode: 0) }
        #expect(throws: EngineCommandError.self) {
            try EngineValidators.validateInvokingUser("alice", effectiveUID: 501, sudoUser: "alice", runner: runner)
        }
        #expect(throws: EngineCommandError.self) {
            try EngineValidators.validateInvokingUser("bob", effectiveUID: 0, sudoUser: "alice", runner: runner)
        }
        #expect(throws: EngineCommandError.self) {
            try EngineValidators.validateInvokingUser("root", effectiveUID: 0, sudoUser: nil, runner: runner)
        }
    }

    @Test("PhysicalNetworkDetector parses scutil, DHCP DNS, and excludes 127.0.0.53")
    func physicalNetworkDetection() {
        let runner = MockCommandRunner { exe, args, _ in
            if exe == "/usr/sbin/scutil" && args.isEmpty {
                return ExecResult(exitCode: 0, stdout: """
                <dictionary> {
                  PrimaryInterface : en0
                  PrimaryService : SVC-UUID-123
                  Router : 192.168.1.1
                }
                """)
            }
            if exe == "/usr/sbin/ipconfig" {
                return ExecResult(exitCode: 0, stdout: "127.0.0.53 192.168.1.1 1.1.1.1\n")
            }
            return ExecResult(exitCode: 0)
        }
        let info = PhysicalNetworkDetector.detect(runner: runner)
        #expect(info.interfaceName == "en0")
        #expect(info.gateway == "192.168.1.1")
        #expect(info.serviceUUID == "SVC-UUID-123")
        #expect(info.dnsServers == ["192.168.1.1", "1.1.1.1"])
    }

    @Test("GroupCommand allocates next free GID inside 7900..<8700 and rejects invalid names")
    func groupAllocation() throws {
        let tmpRoot = NSTemporaryDirectory() + "wgkuma-grp-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: tmpRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: tmpRoot) }

        var created = false
        let runner = MockCommandRunner { exe, args, _ in
            if exe == "/usr/bin/id" { return ExecResult(exitCode: 0, stdout: "uid=501(alice)") }
            if exe == "/usr/bin/dscl", args.contains("-read") {
                return created ? ExecResult(exitCode: 0, stdout: "PrimaryGroupID: 7902\n") : ExecResult(exitCode: 56)
            }
            if exe == "/usr/bin/dscl", args.contains("-list") {
                var out = "staff 20\nwgk_000000000001 7901\n"
                if created { out += "wgk_abcdef012345 7902\n" }
                return ExecResult(exitCode: 0, stdout: out)
            }
            if exe == "/usr/sbin/dseditgroup" {
                created = true
                return ExecResult(exitCode: 0)
            }
            return ExecResult(exitCode: 0)
        }

        let paths = EnginePaths(stateRoot: "\(tmpRoot)/run")
        let ctx = EngineContext(
            paths: paths,
            runner: runner,
            fs: RootFileSystem(requireRootOwnership: false),
            clock: FakeClock(),
            effectiveUID: 0,
            sudoUser: "alice"
        )

        let reqJson = try EngineJSONCodec.encodeLine(EngineGroupRequest(groupName: "wgk_abcdef012345"))
        let outLine = try EngineRouter.dispatch(arguments: ["group", "alice", reqJson], ctx: ctx, executablePath: "/tmp/bin/wgkuma-engine")
        let res = try EngineJSONCodec.decode(EngineGroupResponse.self, from: outLine)
        #expect(res.gid == 7902)

        #expect(throws: EngineCommandError.self) {
            _ = try GroupAndRunCommands.ensureGroup(user: "alice", groupName: "admin", ctx: ctx)
        }
    }

    @Test("SleepPolicyCommand refuses _watchdog when invoked by non-root sudo")
    func watchdogRefusesSudoUser() {
        let runner = MockCommandRunner { _, _, _ in ExecResult(exitCode: 0) }
        let ctx = EngineContext(
            runner: runner,
            fs: RootFileSystem(requireRootOwnership: false),
            clock: FakeClock(),
            effectiveUID: 0,
            sudoUser: "alice"
        )
        #expect(throws: EngineCommandError.self) {
            try SleepPolicyCommand.runWatchdog(user: "alice", appPID: 1234, ctx: ctx)
        }
    }

    @Test("EngineRouter v7 dispatches version, status, and typed JSON requests cleanly")
    func routerTypedJSONDispatch() throws {
        let tmpRoot = NSTemporaryDirectory() + "wgkuma-router-\(UUID().uuidString)"
        defer { try? FileManager.default.removeItem(atPath: tmpRoot) }

        let runner = MockCommandRunner { exe, args, _ in
            if exe == "/usr/bin/id" { return ExecResult(exitCode: 0) }
            if exe == "/sbin/pfctl", args == ["-s", "info"] { return ExecResult(exitCode: 0, stdout: "Status: Enabled\n") }
            if exe == "/sbin/pfctl", args.contains("-s") { return ExecResult(exitCode: 0, stdout: "") }
            return ExecResult(exitCode: 0)
        }
        let ctx = EngineContext(
            paths: EnginePaths(stateRoot: "\(tmpRoot)/run"),
            runner: runner,
            fs: RootFileSystem(requireRootOwnership: false),
            clock: FakeClock(),
            effectiveUID: 0,
            sudoUser: "alice"
        )

        let verLine = try EngineRouter.dispatch(arguments: ["version"], ctx: ctx, executablePath: "/tmp/bin/wgkuma-engine")
        let ver = try EngineJSONCodec.decode(EngineVersionResponse.self, from: verLine)
        #expect(ver.version == EngineConstants.engineVersion)

        let jsonLine = try EngineRouter.dispatch(arguments: ["status", "alice"], ctx: ctx, executablePath: "/tmp/bin/wgkuma-engine")
        let decoded = try EngineJSONCodec.decode(EngineStatusResponse.self, from: jsonLine)
        #expect(!decoded.tunnelUp)
        #expect(decoded.pfEnabled)

        do {
            _ = try EngineRouter.dispatch(arguments: ["up", "alice", "{not-valid-json"], ctx: ctx, executablePath: "/tmp/bin/wgkuma-engine")
            Issue.record("Expected malformed JSON payload to throw")
        } catch let err as EngineCommandError {
            #expect(err.tag == .badArgument)
        }
    }
}
