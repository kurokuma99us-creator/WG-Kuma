import SwiftUI
import AppKit
import WGKumaCore
import WGKumaAppCore

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        // Keep WG-Kuma running in the menu bar when the main window is closed.
        NSApp.setActivationPolicy(.accessory)
        return false
    }
}

@main
struct WGKumaApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var controller = TunnelController()

    var body: some Scene {
        Window("WG-Kuma", id: "main") {
            MainWindowView()
                .environmentObject(controller)
                .frame(minWidth: 820, minHeight: 560)
                .onAppear {
                    NSApp.setActivationPolicy(.regular)
                }
        }
        .defaultSize(width: 920, height: 640)

        MenuBarExtra {
            MenuBarView()
                .environmentObject(controller)
        } label: {
            Image(systemName: menuBarSymbolName)
                .symbolRenderingMode(.hierarchical)
        }
        .menuBarExtraStyle(.window)
    }

    private var menuBarSymbolName: String {
        TunnelPresentation.menuBarSymbol(for: controller.tunnelState)
    }
}
