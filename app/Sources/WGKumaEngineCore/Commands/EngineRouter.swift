import Foundation
import WGKumaCore

/// Parses `wgkuma-engine <subcommand> ...` arguments and returns a single-line JSON string.
public enum EngineRouter {
    public static func dispatch(arguments: [String], ctx: EngineContext, executablePath: String) throws -> String {
        guard let subcommand = arguments.first else {
            throw EngineCommandError(code: 2, tag: "USAGE", message: "usage: wgkuma-engine <up|down|set-mode|update-endpoint|status|route|group|run|sleep-policy|install|uninstall|version> [args...]")
        }
        let rest = Array(arguments.dropFirst())

        switch subcommand {
        case "version":
            return try EngineJSONCodec.encodeLine(["version": EngineConstants.engineVersion])

        case "up":
            guard rest.count >= 2 else {
                throw EngineCommandError(code: 2, tag: "USAGE", message: "usage: wgkuma-engine up <user> <profile_id> [options]")
            }
            var opts = TunnelCommands.UpOptions(user: rest[0], profileId: rest[1])
            var i = 2
            while i < rest.count {
                switch rest[i] {
                case "--mode":
                    guard i + 1 < rest.count, let m = RoutingMode(rawValue: rest[i + 1]) else {
                        throw EngineCommandError(code: 1, tag: "BADARG", message: "invalid --mode")
                    }
                    opts.mode = m; i += 2
                case "--dns-mode":
                    guard i + 1 < rest.count, let d = DNSMode(rawValue: rest[i + 1]) else {
                        throw EngineCommandError(code: 1, tag: "BADARG", message: "invalid --dns-mode")
                    }
                    opts.dnsMode = d; i += 2
                case "--split-domains":
                    guard i + 1 < rest.count else { throw EngineCommandError(code: 1, tag: "BADARG", message: "missing --split-domains") }
                    opts.extraSplitDomains = splitCSV(rest[i + 1]); i += 2
                case "--bypass-domains":
                    guard i + 1 < rest.count else { throw EngineCommandError(code: 1, tag: "BADARG", message: "missing --bypass-domains") }
                    opts.extraBypassDomains = splitCSV(rest[i + 1]); i += 2
                case "--tunnel-subnets":
                    guard i + 1 < rest.count else { throw EngineCommandError(code: 1, tag: "BADARG", message: "missing --tunnel-subnets") }
                    opts.extraTunnelSubnets = splitCSV(rest[i + 1]); i += 2
                default:
                    throw EngineCommandError(code: 1, tag: "BADARG", message: "unknown option: \(rest[i])")
                }
            }
            return try EngineJSONCodec.encodeLine(try TunnelCommands.up(opts, ctx: ctx))

        case "down":
            let user = rest.first ?? ctx.sudoUser ?? ""
            return try EngineJSONCodec.encodeLine(try TunnelCommands.down(user: user, ctx: ctx))

        case "set-mode":
            guard let user = rest.first else {
                throw EngineCommandError(code: 2, tag: "USAGE", message: "usage: wgkuma-engine set-mode <user> [options]")
            }
            var opts = TunnelCommands.SetModeOptions(user: user)
            var i = 1
            while i < rest.count {
                switch rest[i] {
                case "--mode":
                    guard i + 1 < rest.count, let m = RoutingMode(rawValue: rest[i + 1]) else {
                        throw EngineCommandError(code: 1, tag: "BADARG", message: "invalid --mode")
                    }
                    opts.mode = m; i += 2
                case "--dns-mode":
                    guard i + 1 < rest.count, let d = DNSMode(rawValue: rest[i + 1]) else {
                        throw EngineCommandError(code: 1, tag: "BADARG", message: "invalid --dns-mode")
                    }
                    opts.dnsMode = d; i += 2
                case "--split-domains":
                    guard i + 1 < rest.count else { throw EngineCommandError(code: 1, tag: "BADARG", message: "missing --split-domains") }
                    opts.splitDomains = splitCSV(rest[i + 1]); i += 2
                case "--bypass-domains":
                    guard i + 1 < rest.count else { throw EngineCommandError(code: 1, tag: "BADARG", message: "missing --bypass-domains") }
                    opts.bypassDomains = splitCSV(rest[i + 1]); i += 2
                case "--tunnel-subnets":
                    guard i + 1 < rest.count else { throw EngineCommandError(code: 1, tag: "BADARG", message: "missing --tunnel-subnets") }
                    opts.tunnelSubnets = splitCSV(rest[i + 1]); i += 2
                default:
                    throw EngineCommandError(code: 1, tag: "BADARG", message: "unknown option: \(rest[i])")
                }
            }
            return try EngineJSONCodec.encodeLine(try TunnelCommands.setMode(opts, ctx: ctx))

        case "update-endpoint":
            let user = rest.first ?? ctx.sudoUser ?? ""
            return try EngineJSONCodec.encodeLine(try TunnelCommands.updateEndpoint(user: user, ctx: ctx))

        case "status":
            let user = rest.first ?? ctx.sudoUser ?? ""
            return try EngineJSONCodec.encodeLine(try TunnelCommands.status(user: user, ctx: ctx))

        case "route":
            guard let user = rest.first else {
                throw EngineCommandError(code: 2, tag: "USAGE", message: "usage: wgkuma-engine route <user> [--blocks-only] [--local-network] [--tunnel-inbound] [group...]")
            }
            var opts = RoutePFCommand.Options(user: user)
            var i = 1
            while i < rest.count {
                switch rest[i] {
                case "--blocks-only": opts.blocksOnly = true; i += 1
                case "--local-network": opts.localNetwork = true; i += 1
                case "--tunnel-inbound": opts.tunnelInbound = true; i += 1
                default:
                    if rest[i].hasPrefix("--") {
                        throw EngineCommandError(code: 6, tag: "ROUTE_ERROR", message: "unknown option: \(rest[i])")
                    }
                    opts.groups = Array(rest[i...])
                    i = rest.count
                }
            }
            return try EngineJSONCodec.encodeLine(try RoutePFCommand.execute(opts, ctx: ctx))

        case "group":
            guard rest.count >= 2 else {
                throw EngineCommandError(code: 2, tag: "USAGE", message: "usage: wgkuma-engine group <user> <wgk_group>")
            }
            return try EngineJSONCodec.encodeLine(try GroupAndRunCommands.ensureGroup(user: rest[0], groupName: rest[1], ctx: ctx))

        case "run":
            guard rest.count >= 3 else {
                throw EngineCommandError(code: 2, tag: "USAGE", message: "usage: wgkuma-engine run <user> <wgk_group> <target> [args...]")
            }
            let extra = rest.count > 3 ? Array(rest[3...]) : []
            return try EngineJSONCodec.encodeLine(
                try GroupAndRunCommands.runApp(user: rest[0], groupName: rest[1], targetPath: rest[2], extraArgs: extra, ctx: ctx)
            )

        case "sleep-policy":
            guard rest.count >= 2 else {
                throw EngineCommandError(code: 2, tag: "USAGE", message: "usage: wgkuma-engine sleep-policy <user> <status|enable|disable> [args...]")
            }
            let user = rest[0]
            let action = rest[1]
            let actionArgs = Array(rest.dropFirst(2))
            switch action {
            case "status":
                return try EngineJSONCodec.encodeLine(try SleepPolicyCommand.status(user: user, ctx: ctx))
            case "enable":
                guard let rawPID = actionArgs.first, let pid = Int32(rawPID) else {
                    throw EngineCommandError(code: 1, tag: "BADPID", message: "usage: sleep-policy <user> enable <app_pid>")
                }
                return try EngineJSONCodec.encodeLine(try SleepPolicyCommand.enable(user: user, appPID: pid, ctx: ctx))
            case "disable":
                var sleepIfClosed = false
                var force = false
                for flag in actionArgs {
                    switch flag {
                    case "--sleep-if-closed": sleepIfClosed = true
                    case "--force": force = true
                    default: throw EngineCommandError(code: 1, tag: "BADARG", message: "unknown option: \(flag)")
                    }
                }
                return try EngineJSONCodec.encodeLine(try SleepPolicyCommand.disable(user: user, sleepIfClosed: sleepIfClosed, force: force, ctx: ctx))
            case "_watchdog":
                guard let rawPID = actionArgs.first, let pid = Int32(rawPID) else {
                    throw EngineCommandError(code: 1, tag: "BADPID", message: "invalid watchdog pid")
                }
                try SleepPolicyCommand.runWatchdog(user: user, appPID: pid, ctx: ctx)
                return ""
            default:
                throw EngineCommandError(code: 1, tag: "BADARG", message: "unknown sleep-policy action: \(action)")
            }

        case "install":
            let user = rest.first ?? ctx.sudoUser ?? ""
            // Executable lives at <sourceEngineDir>/bin/wgkuma-engine -> parent of bin is sourceEngineDir.
            let binDir = (executablePath as NSString).deletingLastPathComponent
            let sourceEngineDir = (binDir as NSString).deletingLastPathComponent
            return try EngineJSONCodec.encodeLine(
                try InstallCommands.install(sourceEngineDir: sourceEngineDir, targetUser: user, ctx: ctx)
            )

        case "uninstall":
            let user = rest.first ?? ctx.sudoUser ?? ""
            return try EngineJSONCodec.encodeLine(try InstallCommands.uninstall(targetUser: user, ctx: ctx))

        default:
            throw EngineCommandError(code: 2, tag: "USAGE", message: "unknown command: \(subcommand)")
        }
    }

    private static func splitCSV(_ raw: String) -> [String] {
        raw.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }
}
