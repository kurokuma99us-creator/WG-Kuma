import Foundation
import AppKit
import CoreWLAN
import CoreLocation
import Network
import WGKumaCore

@MainActor
public final class NetworkMonitor: NSObject, NetworkMonitoring {
    public private(set) var environment: NetworkEnvironment = NetworkEnvironment(kind: .offline)
    public private(set) var locationAuthState: LocationAuthState = .notDetermined
    public private(set) var isSSIDRedacted: Bool = false
    public var debounceSeconds: Double = 2.5

    public var onStateChanged: (() -> Void)?
    public var onEnvironmentDebounced: ((NetworkEnvironment) -> Void)?
    public var onSystemWake: (() -> Void)?

    private let pathMonitor = NWPathMonitor()
    private let monitorQueue = DispatchQueue(label: "wg-kuma.network-monitor")
    private let locationManager = CLLocationManager()
    private let wifiClient = CWWiFiClient.shared()
    private var debounceTask: Task<Void, Never>?
    private var wakeObserver: NSObjectProtocol?
    private var lastPath: NWPath?

    public override init() {
        super.init()
        locationManager.delegate = self
        wifiClient.delegate = self
        updateLocationAuthState()
    }

    public func start() {
        pathMonitor.pathUpdateHandler = { [weak self] path in
            Task { @MainActor [weak self] in
                self?.lastPath = path
                self?.refreshEnvironment(debounce: true)
            }
        }
        pathMonitor.start(queue: monitorQueue)

        try? wifiClient.startMonitoringEvent(with: .ssidDidChange)
        try? wifiClient.startMonitoringEvent(with: .linkDidChange)
        try? wifiClient.startMonitoringEvent(with: .powerDidChange)

        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                self?.refreshEnvironment(debounce: false)
                self?.onSystemWake?()
            }
        }

        refreshEnvironment(debounce: false)
    }

    public func stop() {
        debounceTask?.cancel()
        pathMonitor.cancel()
        try? wifiClient.stopMonitoringAllEvents()
        if let wakeObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver)
        }
    }

    public func requestLocationPermission() {
        locationManager.requestWhenInUseAuthorization()
        locationManager.startUpdatingLocation()
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
            self?.locationManager.stopUpdatingLocation()
            self?.updateLocationAuthState()
            self?.refreshEnvironment(debounce: false)
        }
    }

    public func openLocationSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices") {
            NSWorkspace.shared.open(url)
        }
    }

    public func refreshNow() {
        updateLocationAuthState()
        refreshEnvironment(debounce: false)
    }

    private func updateLocationAuthState() {
        let next: LocationAuthState
        switch locationManager.authorizationStatus {
        case .authorizedAlways, .authorized:
            next = .authorized
        case .notDetermined:
            next = .notDetermined
        case .denied, .restricted:
            next = .denied
        @unknown default:
            next = .denied
        }
        if next != locationAuthState {
            locationAuthState = next
            onStateChanged?()
        }
    }

    private func refreshEnvironment(debounce: Bool) {
        let prevRedacted = isSSIDRedacted
        let newEnv = detectCurrentEnvironment()
        let changed = newEnv != environment
        environment = newEnv
        if changed || prevRedacted != isSSIDRedacted {
            onStateChanged?()
        }

        guard changed || !debounce else { return }
        debounceTask?.cancel()
        if debounce {
            let delayNs = UInt64(max(0.5, debounceSeconds) * 1_000_000_000)
            debounceTask = Task { [weak self] in
                try? await Task.sleep(nanoseconds: delayNs)
                guard !Task.isCancelled, let self else { return }
                self.onEnvironmentDebounced?(self.environment)
            }
        } else {
            onEnvironmentDebounced?(newEnv)
        }
    }

    private func detectCurrentEnvironment() -> NetworkEnvironment {
        let path = lastPath ?? pathMonitor.currentPath
        if path.status != .satisfied {
            isSSIDRedacted = false
            return NetworkEnvironment(kind: .offline, interfaceName: nil)
        }

        let physicalIfaces = path.availableInterfaces.filter { !$0.name.hasPrefix("utun") }
        let primaryEth = physicalIfaces.first(where: { $0.type == .wiredEthernet })
        let primaryWiFi = physicalIfaces.first(where: { $0.type == .wifi })

        if let eth = primaryEth, path.usesInterfaceType(.wiredEthernet) {
            isSSIDRedacted = false
            return NetworkEnvironment(kind: .ethernet, interfaceName: eth.name)
        }

        if let wifiIface = primaryWiFi,
           path.usesInterfaceType(.wifi) || wifiClient.interface()?.serviceActive() == true {
            let cwIface = wifiClient.interface()
            let rawSSID = cwIface?.ssid()?.trimmingCharacters(in: .whitespacesAndNewlines)
            let cleanSSID: String?
            if let s = rawSSID, !s.isEmpty, s != "<redacted>" {
                cleanSSID = s
                isSSIDRedacted = false
            } else {
                cleanSSID = nil
                isSSIDRedacted = (cwIface?.serviceActive() == true)
            }
            return NetworkEnvironment(kind: .wifi(ssid: cleanSSID), interfaceName: wifiIface.name)
        }

        if let cwIface = wifiClient.interface(), cwIface.serviceActive() {
            let rawSSID = cwIface.ssid()?.trimmingCharacters(in: .whitespacesAndNewlines)
            let cleanSSID: String? = (rawSSID?.isEmpty == false && rawSSID != "<redacted>") ? rawSSID : nil
            isSSIDRedacted = (cleanSSID == nil)
            return NetworkEnvironment(kind: .wifi(ssid: cleanSSID), interfaceName: cwIface.interfaceName)
        }

        if let eth = primaryEth {
            isSSIDRedacted = false
            return NetworkEnvironment(kind: .ethernet, interfaceName: eth.name)
        }

        isSSIDRedacted = false
        return NetworkEnvironment(kind: .other, interfaceName: physicalIfaces.first?.name)
    }
}

extension NetworkMonitor: CLLocationManagerDelegate {
    public nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        Task { @MainActor [weak self] in
            self?.updateLocationAuthState()
            self?.refreshEnvironment(debounce: false)
        }
    }
}

extension NetworkMonitor: CWEventDelegate {
    public nonisolated func ssidDidChangeForWiFiInterface(withName interfaceName: String) {
        Task { @MainActor [weak self] in
            self?.refreshEnvironment(debounce: true)
        }
    }

    public nonisolated func linkDidChangeForWiFiInterface(withName interfaceName: String) {
        Task { @MainActor [weak self] in
            self?.refreshEnvironment(debounce: true)
        }
    }

    public nonisolated func powerStateDidChangeForWiFiInterface(withName interfaceName: String) {
        Task { @MainActor [weak self] in
            self?.refreshEnvironment(debounce: true)
        }
    }
}
