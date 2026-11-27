import Foundation
import AppKit
import CoreWLAN
import CoreLocation
import Network
import WGKumaCore

enum LocationAuthState: Equatable {
    case authorized
    case notDetermined
    case denied
}

@MainActor
final class NetworkMonitor: NSObject, ObservableObject {
    @Published private(set) var environment: NetworkEnvironment = NetworkEnvironment(kind: .offline)
    @Published private(set) var locationAuthState: LocationAuthState = .notDetermined
    @Published private(set) var isSSIDRedacted: Bool = false

    var onEnvironmentDebounced: ((NetworkEnvironment) -> Void)?
    var onSystemWake: (() -> Void)?

    private let pathMonitor = NWPathMonitor()
    private let monitorQueue = DispatchQueue(label: "wg-kuma.network-monitor")
    private let locationManager = CLLocationManager()
    private let wifiClient = CWWiFiClient.shared()
    private var debounceTask: Task<Void, Never>?
    private var wakeObserver: NSObjectProtocol?
    private var lastPath: NWPath?
    var debounceSeconds: Double = 2.5

    override init() {
        super.init()
        locationManager.delegate = self
        wifiClient.delegate = self
        updateLocationAuthState()
    }

    func start() {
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

    func stop() {
        debounceTask?.cancel()
        pathMonitor.cancel()
        try? wifiClient.stopMonitoringAllEvents()
        if let wakeObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver)
        }
    }

    func requestLocationPermission() {
        locationManager.requestWhenInUseAuthorization()
        locationManager.startUpdatingLocation()
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
            self?.locationManager.stopUpdatingLocation()
            self?.updateLocationAuthState()
            self?.refreshEnvironment(debounce: false)
        }
    }

    func openLocationSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices") {
            NSWorkspace.shared.open(url)
        }
    }

    func refreshNow() {
        updateLocationAuthState()
        refreshEnvironment(debounce: false)
    }

    private func updateLocationAuthState() {
        switch locationManager.authorizationStatus {
        case .authorizedAlways, .authorized:
            locationAuthState = .authorized
        case .notDetermined:
            locationAuthState = .notDetermined
        case .denied, .restricted:
            locationAuthState = .denied
        @unknown default:
            locationAuthState = .denied
        }
    }

    private func refreshEnvironment(debounce: Bool) {
        let newEnv = detectCurrentEnvironment()
        let changed = newEnv != environment
        environment = newEnv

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

        // Ignore our own utun interface when inspecting physical transport.
        let physicalIfaces = path.availableInterfaces.filter { !$0.name.hasPrefix("utun") }
        let primaryEth = physicalIfaces.first(where: { $0.type == .wiredEthernet })
        let primaryWiFi = physicalIfaces.first(where: { $0.type == .wifi })

        if let eth = primaryEth, path.usesInterfaceType(.wiredEthernet) {
            isSSIDRedacted = false
            return NetworkEnvironment(kind: .ethernet, interfaceName: eth.name)
        }

        if let wifiIface = primaryWiFi ?? (wifiClient.interface()?.wlanChannel() != nil ? nil : nil),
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
    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        Task { @MainActor [weak self] in
            self?.updateLocationAuthState()
            self?.refreshEnvironment(debounce: false)
        }
    }
}

extension NetworkMonitor: CWEventDelegate {
    nonisolated func ssidDidChangeForWiFiInterface(withName interfaceName: String) {
        Task { @MainActor [weak self] in
            self?.refreshEnvironment(debounce: true)
        }
    }

    nonisolated func linkDidChangeForWiFiInterface(withName interfaceName: String) {
        Task { @MainActor [weak self] in
            self?.refreshEnvironment(debounce: true)
        }
    }

    nonisolated func powerStateDidChangeForWiFiInterface(withName interfaceName: String) {
        Task { @MainActor [weak self] in
            self?.refreshEnvironment(debounce: true)
        }
    }
}
