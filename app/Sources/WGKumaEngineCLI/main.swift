import Foundation
import Darwin
import WGKumaCore
import WGKumaEngineCore

umask(0o077)

let rawExe = CommandLine.arguments.first ?? EngineConstants.installedEngineBinary
let resolvedExe = URL(fileURLWithPath: rawExe).resolvingSymlinksInPath().path
let args = Array(CommandLine.arguments.dropFirst())

// Derive engineDir from our own binary path except during `install`, whose destination
// is always `EngineConstants.installedEngineDir`.
let ctx: EngineContext
if args.first == "install" {
    ctx = EngineContext()
} else {
    let binDir = (resolvedExe as NSString).deletingLastPathComponent
    let engineDir = (binDir as NSString).deletingLastPathComponent
    let paths = EnginePaths(engineDir: engineDir)
    ctx = EngineContext(paths: paths)
}

func emitErrorAndExit(_ payload: EngineErrorPayload) -> Never {
    let line = (try? EngineJSONCodec.encodeLine(payload))
        ?? #"{"code":\#(payload.code),"message":"\#(payload.message)","tag":"\#(payload.tag.rawValue)"}"#
    FileHandle.standardError.write(Data((line + "\n").utf8))
    exit(payload.code)
}

do {
    let output = try EngineRouter.dispatch(arguments: args, ctx: ctx, executablePath: resolvedExe)
    if !output.isEmpty {
        FileHandle.standardOutput.write(Data((output + "\n").utf8))
    }
    exit(0)
} catch let err as EngineCommandError {
    emitErrorAndExit(err.toPayload())
} catch {
    emitErrorAndExit(EngineErrorPayload(code: 1, tag: .internalError, message: error.localizedDescription))
}
