import Foundation
import WGKumaCore

@MainActor
extension TunnelController {
    // MARK: - Unidirectional Settings & Routing Intents

    public func selectProfile(_ profileId: String) {
        settings.selectedProfileId = profileId
        persistSettings()
    }

    public func setAutoRelaunchRunningApps(_ enabled: Bool) {
        settings.autoRelaunchRunningApps = enabled
        persistSettings()
    }

    public func setDDNSCheckInterval(_ seconds: Int) {
        settings.ddnsCheckIntervalSeconds = max(15, min(3600, seconds))
        persistSettings()
    }

    public func setManualDisconnectPolicy(_ policy: ManualDisconnectPolicy) {
        settings.manualDisconnectPolicy = policy
        persistSettings()
    }

    public func setLanguage(_ language: AppLanguage) {
        settings.language = language
        persistSettings()
    }

    public func setLaunchAtLogin(_ enabled: Bool) {
        do {
            try launchAtLoginService.setEnabled(enabled)
            settings.launchAtLogin = enabled
            persistSettings()
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.app, .warning, "Launch at login update failed: \(error.localizedDescription)")
        }
    }

    public func setPreventLidSleepOnAC(_ enabled: Bool) async {
        if enabled && !isEngineReady {
            lastErrorMessage = engineInstalled
                ? l10n.t("請先更新特權引擎至 v\(EngineConstants.engineVersion)", "Please upgrade the privileged engine to v\(EngineConstants.engineVersion) first.")
                : l10n.t("請先安裝特權引擎", "Please install the privileged engine first.")
            return
        }
        settings.preventLidSleepOnAC = enabled
        persistSettings()
        powerMonitor.refreshNow()
        powerSnapshot = powerMonitor.snapshot
        await reconcileLidSleepPolicy(previousPowerSource: nil)
    }

    public func setRoutingMode(_ newMode: RoutingMode) async {
        guard newMode != settings.routingMode else { return }
        settings.routingMode = newMode
        persistSettings()
        await applyLiveRoutingAndDNSConfig(reapplyPF: true)
    }

    public func setDNSMode(_ newDNSMode: DNSMode) async {
        guard newDNSMode != settings.dnsMode else { return }
        settings.dnsMode = newDNSMode
        persistSettings()
        await applyLiveRoutingAndDNSConfig(reapplyPF: false)
    }

    public func applyLiveRoutingAndDNSConfig(reapplyPF: Bool = false) async {
        guard tunnelState.isConnected else { return }
        isBusy = reapplyPF ? true : isBusy
        defer { if reapplyPF { isBusy = false } }
        do {
            metrics = try await lifecycle.applyLiveRoutingAndDNSConfig(
                settings: settings,
                enabledRules: enabledAppRules,
                reapplyPF: reapplyPF,
                log: log
            )
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.ddns, .error, "Routing/DNS update failed: \(error.localizedDescription)")
        }
    }

    public func setAllowLocalNetwork(_ allow: Bool) async {
        settings.allowLocalNetwork = allow
        persistSettings()
        guard tunnelState.isConnected && settings.routingMode == .perApp else { return }
        try? await lifecycle.applyPFRules(settings: settings, enabledGroups: enabledAppRules.map(\.groupName), blocksOnly: false, log: log)
    }

    public func setAllowInboundTunnel(_ allow: Bool) async {
        settings.allowInboundTunnel = allow
        persistSettings()
        guard tunnelState.isConnected && settings.routingMode == .perApp else { return }
        try? await lifecycle.applyPFRules(settings: settings, enabledGroups: enabledAppRules.map(\.groupName), blocksOnly: false, log: log)
    }

    public func updateSplitDNSDomains(_ domains: [String]) async {
        settings.splitDNSDomains = domains
        persistSettings()
        await applyLiveRoutingAndDNSConfig(reapplyPF: false)
    }

    public func updateBypassDNSDomains(_ domains: [String]) async {
        settings.bypassDNSDomains = domains
        persistSettings()
        await applyLiveRoutingAndDNSConfig(reapplyPF: false)
    }

    public func updateTunnelSubnets(_ subnets: [String]) async {
        settings.tunnelSubnets = subnets
        persistSettings()
        await applyLiveRoutingAndDNSConfig(reapplyPF: false)
    }

    // MARK: - Network & Auto-Tunnel Intents

    public func requestLocationPermission() {
        networkMonitor.requestLocationPermission()
        syncNetworkMirror()
    }

    public func openLocationSettings() {
        networkMonitor.openLocationSettings()
    }

    public func refreshNetworkState() {
        networkMonitor.refreshNow()
        syncNetworkMirror()
    }

    public func setAutoTunnelEnabled(_ enabled: Bool) {
        settings.autoTunnel.enabled = enabled
        persistSettings()
        Task { await evaluateAutoTunnel(for: networkEnvironment) }
    }

    public func setAutoTunnelDefaultProfile(_ profileId: String) {
        settings.autoTunnel.defaultProfileId = profileId
        persistSettings()
    }

    public func setAutoTunnelConnectOnEthernet(_ enabled: Bool) {
        settings.autoTunnel.connectOnEthernet = enabled
        persistSettings()
        Task { await evaluateAutoTunnel(for: networkEnvironment) }
    }

    public func setAutoTunnelCaseInsensitive(_ enabled: Bool) {
        settings.autoTunnel.caseInsensitiveMatching = enabled
        persistSettings()
    }

    public func handleNetworkChange(_ env: NetworkEnvironment) async {
        networkEnvironment = env
        let desc = TunnelPresentation.networkSummary(for: env, l10n: L10n(language: .en))
        log(.autoTunnel, .info, "Network changed -> \(desc)")
        if tunnelState.isConnected && env.kind != .offline {
            await checkDDNSNow(reason: "network-change")
        }
        await evaluateAutoTunnel(for: env)
    }

    public func evaluateAutoTunnel(for env: NetworkEnvironment) async {
        guard isEngineReady else { return }
        let decision = autoTunnel.evaluate(
            environment: env,
            config: settings.autoTunnel,
            fallbackProfileId: selectedProfile?.id,
            isCurrentlyConnected: tunnelState.isConnected
        )
        isManualAutoTunnelOverrideActive = autoTunnel.isManualOverrideActive

        switch decision {
        case .connect(let profileId, let reason):
            log(.autoTunnel, .info, "Auto-Tunnel -> CONNECT (\(reason)) using '\(profileId)'")
            settings.selectedProfileId = profileId
            persistSettings()
            await connectInternal(profileId: profileId, reason: reason)
        case .disconnectDirect(let reason, let trustedSSID):
            log(.autoTunnel, .info, "Auto-Tunnel -> DISCONNECT DIRECT (\(reason))")
            await disconnectInternal(releaseDirect: true, trustedSSID: trustedSSID, reason: reason)
        case .keepCurrent(let reason):
            if let ssid = env.currentSSID,
               !tunnelState.isConnected,
               !autoTunnel.isManualOverrideActive,
               autoTunnel.isTrustedWiFi(ssid, config: settings.autoTunnel) {
                tunnelState = .pausedTrustedWiFi(ssid: ssid)
            } else if reason == "auto-tunnel-disabled", case .pausedTrustedWiFi = tunnelState {
                tunnelState = .disconnected
            }
        }
    }

    public func resumeAutoTunnelOverride() async {
        autoTunnel.clearManualOverride()
        isManualAutoTunnelOverrideActive = false
        log(.autoTunnel, .info, "Manual override cleared; re-evaluating network")
        await evaluateAutoTunnel(for: networkEnvironment)
    }

    public func addTrustedSSID(_ raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        if !settings.autoTunnel.trustedSSIDs.contains(where: { $0.caseInsensitiveCompare(trimmed) == .orderedSame }) {
            settings.autoTunnel.trustedSSIDs.append(trimmed)
            persistSettings()
            Task { await evaluateAutoTunnel(for: networkEnvironment) }
        }
    }

    public func removeTrustedSSID(_ ssid: String) {
        settings.autoTunnel.trustedSSIDs.removeAll { $0 == ssid }
        persistSettings()
        Task { await evaluateAutoTunnel(for: networkEnvironment) }
    }

    // MARK: - Split-Tunneling Apps & Profile Intents

    public func rule(for app: DiscoveredApp) -> AppRule {
        splitApps.rule(for: app, in: settings.appRules)
    }

    public func setAppEnabled(_ app: DiscoveredApp, enabled: Bool) async {
        var r = rule(for: app)
        r.enabled = enabled
        splitApps.upsertRule(r, into: &settings.appRules)
        persistSettings()
        await applyRuleToggle(r, enabled: enabled)
    }

    public func toggleRule(_ rule: AppRule, enabled: Bool) async {
        var updated = rule
        updated.enabled = enabled
        splitApps.upsertRule(updated, into: &settings.appRules)
        persistSettings()
        await applyRuleToggle(updated, enabled: enabled)
    }

    public func addCustomTarget(url: URL) async {
        let rule = splitApps.makeCustomRule(for: url)
        splitApps.upsertRule(rule, into: &settings.appRules)
        persistSettings()
        await applyRuleToggle(rule, enabled: true)
    }

    public func removeCustomRule(_ rule: AppRule) async {
        settings.appRules.removeAll { $0.path == rule.path }
        persistSettings()
        if tunnelState.isConnected && settings.routingMode == .perApp {
            try? await lifecycle.applyPFRules(settings: settings, enabledGroups: enabledAppRules.map(\.groupName), blocksOnly: false, log: log)
        }
    }

    private func applyRuleToggle(_ rule: AppRule, enabled: Bool) async {
        guard isEngineReady else { return }
        do {
            if enabled {
                _ = try await engine.ensureGroup(rule.groupName)
            }
            if tunnelState.isConnected && settings.routingMode == .perApp {
                try await lifecycle.applyPFRules(settings: settings, enabledGroups: enabledAppRules.map(\.groupName), blocksOnly: false, log: log)
            }
            refreshRunningAppStatuses()
            if enabled && splitApps.needsRelaunchPrompt(for: rule) {
                if settings.autoRelaunchRunningApps {
                    await relaunchAppInTunnel(rule)
                } else {
                    pendingRelaunch = PendingRelaunchPrompt(rule: rule)
                }
            }
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.app, .error, "Failed updating app rule '\(rule.name)': \(error.localizedDescription)")
        }
    }

    public func relaunchAppInTunnel(_ rule: AppRule) async {
        pendingRelaunch = nil
        guard isEngineReady else { return }
        do {
            let out = try await splitApps.relaunchInTunnel(rule)
            log(.app, .info, "Relaunched '\(rule.name)' inside group \(rule.groupName): \(out.trimmingCharacters(in: .whitespacesAndNewlines))")
            refreshRunningAppStatuses()
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.app, .error, "Relaunch '\(rule.name)' failed: \(error.localizedDescription)")
        }
    }

    public func launchAppInTunnel(_ rule: AppRule) async {
        guard isEngineReady else { return }
        do {
            let out = try await splitApps.launchInTunnel(rule)
            log(.app, .info, "Launched '\(rule.name)' inside group \(rule.groupName): \(out.trimmingCharacters(in: .whitespacesAndNewlines))")
            refreshRunningAppStatuses()
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.app, .error, "Launch '\(rule.name)' failed: \(error.localizedDescription)")
        }
    }

    public func importProfile(url: URL) {
        do {
            let res = try profileCoordinator.importFile(url: url, settings: &settings)
            profiles = res.all
            persistSettings()
            log(.app, .info, "Imported profile '\(res.created.name)' (\(res.created.parsed.endpointDisplay))")
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.app, .error, "Import profile failed: \(error.localizedDescription)")
        }
    }

    public func saveProfile(name: String, rawConfig: String, existingId: String? = nil) throws {
        let res = try profileCoordinator.save(name: name, rawConfig: rawConfig, existingId: existingId, settings: &settings)
        profiles = res.all
        persistSettings()
        log(.app, .info, "Saved profile '\(res.saved.name)' (\(res.saved.parsed.endpointDisplay))")
    }

    public func deleteProfile(id: String) {
        do {
            profiles = try profileCoordinator.delete(id: id, settings: &settings)
            persistSettings()
            log(.app, .info, "Deleted profile '\(id)'")
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.app, .error, "Delete profile failed: \(error.localizedDescription)")
        }
    }
}
