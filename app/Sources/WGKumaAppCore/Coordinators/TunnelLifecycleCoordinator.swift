import Foundation
import WGKumaCore

public struct DDNSCheckOutcome: Equatable, Sendable {
    public let checkedAt: Date
    public let updatedEndpointIP: String?
    public let message: String

    public init(checkedAt: Date, updatedEndpointIP: String?, message: String) {
        self.checkedAt = checkedAt
        self.updatedEndpointIP = updatedEndpointIP
        self.message = message
    }
}

/// Owns tunnel connect/disconnect, Kill Switch PF locking, live mode/DNS/subnet switching,
/// and DDNS endpoint health checks.
@MainActor
public final class TunnelLifecycleCoordinator {
    private let engine: EngineControlling
    private let ddnsMonitor: DDNSMonitoring

    private var statusPollTask: Task<Void, Never>?
    private var isCheckingDDNS = false
    private var lastStaleCheckAt: Date = .distantPast

    public init(engine: EngineControlling, ddnsMonitor: DDNSMonitoring) {
        self.engine = engine
        self.ddnsMonitor = ddnsMonitor
    }

    public func stopMonitoring() {
        statusPollTask?.cancel()
        statusPollTask = nil
        ddnsMonitor.stop()
    }

    public func updateDDNSInterval(_ seconds: Int) {
        ddnsMonitor.updateInterval(seconds)
    }

    public func startDDNSMonitor(intervalSeconds: Int, onTick: @escaping () async -> Void) {
        ddnsMonitor.start(intervalSeconds: intervalSeconds, onTick: onTick)
    }

    public func stopDDNSMonitor() {
        ddnsMonitor.stop()
    }

    public func startStatusPolling(intervalNanoseconds: UInt64 = 5_000_000_000, onPoll: @escaping () async -> Void) {
        statusPollTask?.cancel()
        statusPollTask = Task {
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: intervalNanoseconds)
                guard !Task.isCancelled else { break }
                await onPoll()
            }
        }
    }

    public func applyPFRules(
        settings: AppSettings,
        enabledGroups: [String],
        blocksOnly: Bool,
        log: (LogCategory, LogLevel, String) -> Void
    ) async throws {
        guard engine.isEngineInstalled(), !engine.needsEngineUpgrade() else { return }
        if settings.routingMode == .global && !blocksOnly {
            _ = try await engine.applyRoutes(groups: [], blocksOnly: false, localNetwork: false, tunnelInbound: false)
            return
        }
        let out = try await engine.applyRoutes(
            groups: enabledGroups,
            blocksOnly: blocksOnly,
            localNetwork: settings.allowLocalNetwork,
            tunnelInbound: !blocksOnly && settings.allowInboundTunnel
        )
        log(.pf, .info, out.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    public func connect(
        profileId: String,
        reason: String,
        settings: AppSettings,
        enabledRules: [AppRule],
        log: (LogCategory, LogLevel, String) -> Void
    ) async throws -> LiveTunnelMetrics {
        log(.tunnel, .info, "Connecting profile '\(profileId)' (\(reason)) mode=\(settings.routingMode.rawValue) dns=\(settings.dnsMode.rawValue)")

        for rule in enabledRules {
            _ = try await engine.ensureGroup(rule.groupName)
        }

        let out = try await engine.up(
            profileId: profileId,
            mode: settings.routingMode,
            dnsMode: settings.dnsMode,
            splitDomains: settings.splitDNSDomains,
            bypassDomains: settings.bypassDNSDomains,
            tunnelSubnets: settings.tunnelSubnets
        )
        log(.tunnel, .info, out.trimmingCharacters(in: .whitespacesAndNewlines))

        try await applyPFRules(
            settings: settings,
            enabledGroups: enabledRules.map(\.groupName),
            blocksOnly: false,
            log: log
        )
        return try await engine.fetchStatus()
    }

    public func disconnect(
        releaseDirect: Bool,
        reason: String,
        settings: AppSettings,
        enabledRules: [AppRule],
        log: (LogCategory, LogLevel, String) -> Void
    ) async throws -> LiveTunnelMetrics {
        ddnsMonitor.stop()

        if !releaseDirect && settings.routingMode == .perApp && !enabledRules.isEmpty {
            try await applyPFRules(
                settings: settings,
                enabledGroups: enabledRules.map(\.groupName),
                blocksOnly: true,
                log: log
            )
        }

        let out = try await engine.down()
        log(.tunnel, .info, "Disconnected (\(reason)): \(out.trimmingCharacters(in: .whitespacesAndNewlines))")

        if releaseDirect {
            _ = try await engine.applyRoutes(groups: [], blocksOnly: false, localNetwork: false, tunnelInbound: false)
            log(.pf, .info, "PF anchor cleared; tagged apps switched to direct network")
        }

        return (try? await engine.fetchStatus()) ?? LiveTunnelMetrics()
    }

    public func applyLiveRoutingAndDNSConfig(
        settings: AppSettings,
        enabledRules: [AppRule],
        reapplyPF: Bool,
        log: (LogCategory, LogLevel, String) -> Void
    ) async throws -> LiveTunnelMetrics {
        let out = try await engine.setMode(
            mode: settings.routingMode,
            dnsMode: settings.dnsMode,
            splitDomains: settings.splitDNSDomains,
            bypassDomains: settings.bypassDNSDomains,
            tunnelSubnets: settings.tunnelSubnets
        )
        log(.tunnel, .info, out.trimmingCharacters(in: .whitespacesAndNewlines))
        if reapplyPF {
            try await applyPFRules(
                settings: settings,
                enabledGroups: enabledRules.map(\.groupName),
                blocksOnly: false,
                log: log
            )
        }
        return try await engine.fetchStatus()
    }

    public func checkDDNS(
        reason: String,
        l10n: L10n,
        log: (LogCategory, LogLevel, String) -> Void
    ) async -> DDNSCheckOutcome? {
        guard engine.isEngineInstalled(), !engine.needsEngineUpgrade(), !isCheckingDDNS else { return nil }
        isCheckingDDNS = true
        defer { isCheckingDDNS = false }

        do {
            let res = try await engine.updateEndpoint()
            let now = Date()
            switch res.kind {
            case .updated(let oldIP, let newIP):
                log(.ddns, .info, "[\(reason)] Endpoint DDNS updated: \(oldIP) -> \(newIP)")
                return DDNSCheckOutcome(checkedAt: now, updatedEndpointIP: newIP, message: "\(oldIP) → \(newIP)")
            case .unchanged(let ip):
                if reason != "periodic" {
                    log(.ddns, .info, "[\(reason)] Endpoint unchanged: \(ip)")
                }
                return DDNSCheckOutcome(checkedAt: now, updatedEndpointIP: nil, message: "\(ip) (\(l10n.t("無變更", "unchanged")))")
            case .notRunning:
                return DDNSCheckOutcome(checkedAt: now, updatedEndpointIP: nil, message: l10n.t("隧道未執行", "Not running"))
            }
        } catch {
            log(.ddns, .warning, "[\(reason)] DDNS check error: \(error.localizedDescription)")
            return DDNSCheckOutcome(checkedAt: Date(), updatedEndpointIP: nil, message: error.localizedDescription)
        }
    }

    public func shouldTriggerStaleHandshakeCheck(latestHandshake: Date?, now: Date = Date()) -> Bool {
        guard let hs = latestHandshake else { return false }
        if now.timeIntervalSince(hs) > 150 && now.timeIntervalSince(lastStaleCheckAt) > 30 {
            lastStaleCheckAt = now
            return true
        }
        return false
    }
}
