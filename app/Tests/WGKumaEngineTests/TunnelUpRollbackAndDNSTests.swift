import Foundation
import Darwin
import Testing
@testable import WGKumaCore
@testable import WGKumaEngineCore

private final class FakeProcessSignaler: ProcessSignaling, @unchecked Sendable {
    private let lock = NSLock()
    private var alivePIDs: Set<Int32>
    private(set) var signals: [(sig: Int32, pid: Int32)] = []

    init(alivePIDs: Set<Int32> = []) {
        self.alivePIDs = alivePIDs
    }

    func markAlive(_ pid: Int32) {
        lock.lock(); alivePIDs.insert(pid); lock.unlock()
    }

    func isAlive(_ pid: Int32) -> Bool {
        lock.lock(); defer { lock.unlock() }; return alivePIDs.contains(pid)
    }

    @discardableResult
    func sendSignal(_ sig: Int32, to pid: Int32) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        signals.append((sig, pid))
        if sig == SIGTERM || sig == SIGKILL {
            alivePIDs.remove(pid)
        }
        return true
    }
}

@Suite("TunnelUpRollbackAndDNS")
struct TunnelUpRollbackAndDNSTests {
    private let validConf = """
    [Interface]
    PrivateKey = cGFzc3dvcmQxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ=
    Address = 10.66.66.2/32
    DNS = 10.66.66.1, corp.internal

    [Peer]
    PublicKey = cHVibGlja2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM=
    Endpoint = vpn.example.com:51820
    AllowedIPs = 0.0.0.0/0
    """

    @Test("TunnelUpDownCommand.up aborts with conflictVPN when outer utun routes endpoint")
    func upRejectsConflictVPN() throws {
        let tmpRoot = NSTemporaryDirectory() + "wgkuma-conflict-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: tmpRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: tmpRoot) }

        let paths = EnginePaths(
            engineDir: "\(tmpRoot)/engine",
            stateRoot: "\(tmpRoot)/run",
            persistStateDir: "\(tmpRoot)/persist",
            installRoot: tmpRoot,
            sudoersPath: "\(tmpRoot)/sudoers",
            wireguardRunDir: "\(tmpRoot)/wgsock",
            resolverDir: "\(tmpRoot)/resolver"
        )
        let runner = MockCommandRunner { exe, args, _ in
            if exe == "/usr/bin/id" { return ExecResult(exitCode: 0) }
            if exe == "/usr/bin/dscl" { return ExecResult(exitCode: 0, stdout: "NFSHomeDirectory: /Users/alice\n") }
            if exe == "/usr/bin/sudo", args.contains("/bin/test") { return ExecResult(exitCode: 0) }
            if exe == "/usr/bin/sudo", args.contains("/bin/cat") { return ExecResult(exitCode: 0, stdout: validConf) }
            if exe == paths.dnsdBinary {
                return ExecResult(exitCode: 0, stdout: #"{"host":"vpn.example.com","ip":"198.51.100.20","ttl":60,"server":"1.1.1.1:53"}"#)
            }
            if exe == "/sbin/route", args == ["-n", "get", "198.51.100.20"] {
                return ExecResult(exitCode: 0, stdout: "   interface: utun3\n")
            }
            return ExecResult(exitCode: 0)
        }
        let ctx = EngineContext(
            paths: paths,
            runner: runner,
            fs: RootFileSystem(requireRootOwnership: false, executableChecker: { _ in true }),
            clock: FakeClock(),
            effectiveUID: 0,
            sudoUser: "alice"
        )

        do {
            _ = try TunnelUpDownCommand.up(user: "alice", request: EngineUpRequest(profileId: "office"), ctx: ctx)
            Issue.record("Expected conflictVPN error")
        } catch let err as EngineCommandError {
            #expect(err.tag == .conflictVPN)
        }
    }

    @Test("TunnelUpDownCommand.up rolls back spawned wireguard-go and state when handshake times out")
    func upRollsBackOnHandshakeTimeout() throws {
        // Keep socket path well below Darwin's 104-byte sockaddr_un.sun_path limit.
        let shortId = String(UUID().uuidString.prefix(8))
        let tmpRoot = "/tmp/wgk-\(shortId)"
        let wgSockDir = "\(tmpRoot)/s"
        try FileManager.default.createDirectory(atPath: wgSockDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: tmpRoot) }

        let sockPath = "\(wgSockDir)/utun8.sock"
        let sockFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        defer { if sockFD >= 0 { Darwin.close(sockFD) }; _ = unlink(sockPath) }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        _ = sockPath.withCString { ptr in
            withUnsafeMutableBytes(of: &addr.sun_path) { buf in
                strncpy(buf.baseAddress!.assumingMemoryBound(to: CChar.self), ptr, buf.count - 1)
            }
        }
        let bindLen = socklen_t(MemoryLayout<sockaddr_un>.size)
        let bindRC = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(sockFD, $0, bindLen) }
        }
        #expect(bindRC == 0)

        let paths = EnginePaths(
            engineDir: "\(tmpRoot)/engine",
            stateRoot: "\(tmpRoot)/run",
            persistStateDir: "\(tmpRoot)/persist",
            installRoot: tmpRoot,
            sudoersPath: "\(tmpRoot)/sudoers",
            wireguardRunDir: wgSockDir,
            resolverDir: "\(tmpRoot)/resolver"
        )
        let signaler = FakeProcessSignaler()
        let fakeWGPID: Int32 = 4242

        let runner = MockCommandRunner(
            spawnHandler: { _, _, env in
                if let nameFile = env?["WG_TUN_NAME_FILE"] {
                    try? "utun8\n".write(toFile: nameFile, atomically: true, encoding: .utf8)
                }
                signaler.markAlive(fakeWGPID)
                return fakeWGPID
            },
            handler: { exe, args, _ in
                if exe == "/usr/bin/id" { return ExecResult(exitCode: 0) }
                if exe == "/usr/bin/dscl" { return ExecResult(exitCode: 0, stdout: "NFSHomeDirectory: /Users/alice\n") }
                if exe == "/usr/bin/sudo", args.contains("/bin/test") { return ExecResult(exitCode: 0) }
                if exe == "/usr/bin/sudo", args.contains("/bin/cat") { return ExecResult(exitCode: 0, stdout: validConf) }
                if exe == paths.dnsdBinary {
                    return ExecResult(exitCode: 0, stdout: #"{"host":"vpn.example.com","ip":"198.51.100.20","ttl":60,"server":"1.1.1.1:53"}"#)
                }
                if exe == "/sbin/route", args == ["-n", "get", "198.51.100.20"] {
                    return ExecResult(exitCode: 0, stdout: "   interface: en0\n")
                }
                if exe == "/bin/ps", args.contains("uid=") {
                    return ExecResult(exitCode: 0, stdout: "0\n")
                }
                if exe == "/bin/ps", args.contains("command=") {
                    return ExecResult(exitCode: 0, stdout: "\(paths.wireguardGoBinary) -f utun\n")
                }
                if exe == "/sbin/ifconfig", args == ["utun8"] {
                    return signaler.isAlive(fakeWGPID) ? ExecResult(exitCode: 0) : ExecResult(exitCode: 1)
                }
                if exe == paths.wgBinary, args.contains("latest-handshakes") {
                    return ExecResult(exitCode: 0, stdout: "peerkey\t0\n")
                }
                return ExecResult(exitCode: 0)
            }
        )

        let ctx = EngineContext(
            paths: paths,
            runner: runner,
            fs: RootFileSystem(requireRootOwnership: false, executableChecker: { _ in true }),
            clock: FakeClock(),
            signaler: signaler,
            effectiveUID: 0,
            sudoUser: "alice"
        )

        do {
            _ = try TunnelUpDownCommand.up(user: "alice", request: EngineUpRequest(profileId: "office"), ctx: ctx)
            Issue.record("Expected noHandshake error")
        } catch let err as EngineCommandError {
            #expect(err.tag == .noHandshake)
        }

        // Rollback must have terminated fakeWGPID and wiped runtime state.
        #expect(!signaler.isAlive(fakeWGPID))
        #expect(signaler.signals.contains { $0.pid == fakeWGPID && $0.sig == SIGTERM })
        #expect(ctx.store.loadTunnelState(for: "alice") == nil)
    }

    @Test("RouteAndDNSManager preserves user-managed /etc/resolver files and cleans up only WG-Kuma resolvers")
    func splitDNSResolverSafety() throws {
        let tmpRoot = NSTemporaryDirectory() + "wgkuma-dns-\(UUID().uuidString)"
        let resolverDir = "\(tmpRoot)/resolver"
        try FileManager.default.createDirectory(atPath: resolverDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: tmpRoot) }

        let userOwnedFile = "\(resolverDir)/custom.lan"
        try "nameserver 9.9.9.9\n".write(toFile: userOwnedFile, atomically: true, encoding: .utf8)

        let paths = EnginePaths(
            engineDir: "\(tmpRoot)/engine",
            stateRoot: "\(tmpRoot)/run",
            persistStateDir: "\(tmpRoot)/persist",
            installRoot: tmpRoot,
            sudoersPath: "\(tmpRoot)/sudoers",
            wireguardRunDir: "\(tmpRoot)/wgsock",
            resolverDir: resolverDir
        )
        let runner = MockCommandRunner { _, _, _ in ExecResult(exitCode: 0) }
        let ctx = EngineContext(
            paths: paths,
            runner: runner,
            fs: RootFileSystem(requireRootOwnership: false, executableChecker: { _ in true }),
            clock: FakeClock(),
            effectiveUID: 0,
            sudoUser: "alice"
        )

        var st = TunnelRuntimeState(
            interfaceName: "utun6",
            pid: 1001,
            clientIP: "10.6.0.2",
            clientCIDR: "10.6.0.2/32",
            profileId: "home",
            mode: .perApp,
            dnsMode: .split,
            endpointHost: "vpn.example.com",
            endpointPort: 51820,
            endpointIP: "203.0.113.5",
            peerPublicKey: "cHVibGlja2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM=",
            mtu: 1420,
            keepalive: 25,
            dnsIPs: ["10.6.0.1"],
            allowedIPs: ["0.0.0.0/0"],
            extraTunnelSubnets: [],
            splitDomains: ["custom.lan", "*.corp.internal"],
            bypassDomains: [],
            physInterface: "en0",
            physGateway: "192.168.1.1",
            physService: "SVC-1",
            physDNS: ["192.168.1.1"]
        )

        ctx.routeDNS.applySplitDNS(state: &st)
        #expect(st.appliedResolvers == ["corp.internal"])
        #expect((try String(contentsOfFile: userOwnedFile, encoding: .utf8)) == "nameserver 9.9.9.9\n")

        let managedContent = try String(contentsOfFile: "\(resolverDir)/corp.internal", encoding: .utf8)
        #expect(managedContent.contains("# managed-by: wg-kuma"))
        #expect(managedContent.contains("nameserver 10.6.0.1"))

        ctx.routeDNS.clearSplitDNS(state: &st)
        #expect(!FileManager.default.fileExists(atPath: "\(resolverDir)/corp.internal"))
        #expect(FileManager.default.fileExists(atPath: userOwnedFile))
    }
}
