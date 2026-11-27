import Foundation
import WGKumaCore

/// Dispatches `wgkuma-engine <subcommand> <user> [<json-request>]` using strongly-typed
/// `Codable` DTOs from `WGKumaCore.EngineProtocol` and returns single-line JSON.
public enum EngineRouter {
    public static func dispatch(arguments: [String], ctx: EngineContext, executablePath: String) throws -> String {
        guard let subcommand = arguments.first else {
            throw EngineCommandError(
                code: 2,
                tag: .usage,
                message: "usage: wgkuma-engine <up|down|set-mode|update-endpoint|status|route|group|run|sleep-policy|install|uninstall|version> [args...]"
            )
        }
        let rest = Array(arguments.dropFirst())

        switch subcommand {
        case "version":
            return try EngineJSONCodec.encodeLine(EngineVersionResponse())

        case "up":
            guard rest.count == 2 else {
                throw EngineCommandError(code: 2, tag: .usage, message: "usage: wgkuma-engine up <user> <json>")
            }
            let req = try decodeRequest(EngineUpRequest.self, from: rest[1])
            return try EngineJSONCodec.encodeLine(try TunnelUpDownCommand.up(user: rest[0], request: req, ctx: ctx))

        case "down":
            let user = rest.first ?? ctx.sudoUser ?? ""
            return try EngineJSONCodec.encodeLine(try TunnelUpDownCommand.down(user: user, ctx: ctx))

        case "set-mode":
            guard rest.count == 2 else {
                throw EngineCommandError(code: 2, tag: .usage, message: "usage: wgkuma-engine set-mode <user> <json>")
            }
            let req = try decodeRequest(EngineSetModeRequest.self, from: rest[1])
            return try EngineJSONCodec.encodeLine(try TunnelModeAndDDNSCommand.setMode(user: rest[0], request: req, ctx: ctx))

        case "update-endpoint":
            let user = rest.first ?? ctx.sudoUser ?? ""
            return try EngineJSONCodec.encodeLine(try TunnelModeAndDDNSCommand.updateEndpoint(user: user, ctx: ctx))

        case "status":
            let user = rest.first ?? ctx.sudoUser ?? ""
            return try EngineJSONCodec.encodeLine(try TunnelStatusCommand.execute(user: user, ctx: ctx))

        case "route":
            guard let user = rest.first else {
                throw EngineCommandError(code: 2, tag: .usage, message: "usage: wgkuma-engine route <user> [<json>]")
            }
            let req = rest.count >= 2 ? try decodeRequest(EngineRouteRequest.self, from: rest[1]) : EngineRouteRequest()
            return try EngineJSONCodec.encodeLine(try RoutePFCommand.execute(user: user, request: req, ctx: ctx))

        case "group":
            guard rest.count == 2 else {
                throw EngineCommandError(code: 2, tag: .usage, message: "usage: wgkuma-engine group <user> <json>")
            }
            let groupName: String
            if rest[1].trimmingCharacters(in: .whitespaces).hasPrefix("{") {
                groupName = try decodeRequest(EngineGroupRequest.self, from: rest[1]).groupName
            } else {
                groupName = rest[1]
            }
            return try EngineJSONCodec.encodeLine(try GroupAndRunCommands.ensureGroup(user: rest[0], groupName: groupName, ctx: ctx))

        case "run":
            guard rest.count == 2 else {
                throw EngineCommandError(code: 2, tag: .usage, message: "usage: wgkuma-engine run <user> <json>")
            }
            let req = try decodeRequest(EngineLaunchRequest.self, from: rest[1])
            return try EngineJSONCodec.encodeLine(try GroupAndRunCommands.runApp(user: rest[0], request: req, ctx: ctx))

        case "sleep-policy":
            guard rest.count >= 2 else {
                throw EngineCommandError(code: 2, tag: .usage, message: "usage: wgkuma-engine sleep-policy <user> <json>")
            }
            let user = rest[0]
            if rest[1] == "_watchdog" {
                guard rest.count == 3, let pid = Int32(rest[2]) else {
                    throw EngineCommandError(code: 1, tag: .badPID, message: "invalid watchdog pid")
                }
                try SleepPolicyCommand.runWatchdog(user: user, appPID: pid, ctx: ctx)
                return ""
            }
            guard rest.count == 2 else {
                throw EngineCommandError(code: 2, tag: .usage, message: "usage: wgkuma-engine sleep-policy <user> <json>")
            }
            let req = try decodeRequest(EngineSleepRequest.self, from: rest[1])
            return try EngineJSONCodec.encodeLine(try SleepPolicyCommand.execute(user: user, request: req, ctx: ctx))

        case "install":
            let user = rest.first ?? ctx.sudoUser ?? ""
            let binDir = (executablePath as NSString).deletingLastPathComponent
            let sourceEngineDir = (binDir as NSString).deletingLastPathComponent
            return try EngineJSONCodec.encodeLine(
                try InstallCommands.install(sourceEngineDir: sourceEngineDir, targetUser: user, ctx: ctx)
            )

        case "uninstall":
            let user = rest.first ?? ctx.sudoUser ?? ""
            return try EngineJSONCodec.encodeLine(try InstallCommands.uninstall(targetUser: user, ctx: ctx))

        default:
            throw EngineCommandError(code: 2, tag: .usage, message: "unknown command: \(subcommand)")
        }
    }

    private static func decodeRequest<T: Decodable>(_ type: T.Type, from raw: String) throws -> T {
        do {
            return try EngineJSONCodec.decode(type, from: raw)
        } catch {
            throw EngineCommandError(code: 1, tag: .badArgument, message: "invalid JSON payload: \(error.localizedDescription)")
        }
    }
}
