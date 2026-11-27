import Foundation
import Darwin
import WGKumaCore
import WGKumaEngineCore

umask(0o077)

let rawExe = CommandLine.arguments.first ?? EngineConstants.installedEngineBinary
let resolvedExe = URL(fileURLWithPath: rawExe).resolvingSymlinksInPath().path
let args = Array(CommandLine.arguments.dropFirst())

// When running from an installed location, derive engineDir from our own binary path
// (except for `install`, whose destination is always EngineConstants.installedEngineDir).
let ctx: EngineContext
if args.first == "install" {
    ctx = EngineContext()
} else {
    let binDir = (resolvedExe as NSString).deletingLastPathComponent
    let engineDir = (binDir as NSString).deletingLastPathComponent
    let paths = EnginePaths(engineDir: engineDir)
    ctx = EngineContext(paths: paths)
}

do {
    let output = try EngineRouter.dispatch(arguments: args, ctx: ctx, executablePath: resolvedExe)
    if !output.isEmpty {
        FileHandle.standardOutput.write(Data((output + "\n").utf8))
    }
    exit(0)
} catch let err as EngineCommandError {
    let msg = (err.errorDescription ?? err.message) + "\n"
    FileHandle.standardError.write(Data(msg.utf8))
    exit(err.code)
} catch {
    let msg = "ENGINE_ERROR: \(error.localizedDescription)\n"
    FileHandle.standardError.write(Data(msg.utf8))
    exit(1)
}
