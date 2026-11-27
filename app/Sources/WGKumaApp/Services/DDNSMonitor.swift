import Foundation

@MainActor
final class DDNSMonitor {
    private var loopTask: Task<Void, Never>?
    private var intervalSeconds: Int = 60
    private var onTick: (() async -> Void)?

    func start(intervalSeconds: Int, onTick: @escaping () async -> Void) {
        self.intervalSeconds = max(15, min(3600, intervalSeconds))
        self.onTick = onTick
        restartLoop()
    }

    func updateInterval(_ seconds: Int) {
        let clamped = max(15, min(3600, seconds))
        guard clamped != intervalSeconds else { return }
        intervalSeconds = clamped
        if loopTask != nil {
            restartLoop()
        }
    }

    func stop() {
        loopTask?.cancel()
        loopTask = nil
    }

    func triggerImmediateCheck() {
        guard let onTick else { return }
        Task {
            await onTick()
        }
    }

    private func restartLoop() {
        loopTask?.cancel()
        guard let onTick else { return }
        let sec = intervalSeconds
        loopTask = Task {
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: UInt64(sec) * 1_000_000_000)
                guard !Task.isCancelled else { break }
                await onTick()
            }
        }
    }
}
