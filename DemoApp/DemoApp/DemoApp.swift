import DeviceTrustKit
import SwiftUI

@main
struct DemoApp: App {
    var body: some Scene {
        WindowGroup { ContentView() }
    }
}

struct ContentView: View {
    @State private var signalsJSON = "Tap “Collect signals”."
    @State private var attestStatus = ""
    /// Status line plus the raw values a server verifier needs, as JSON for the pasteboard.
    @State private var attestExport = ""
    @State private var gestureCount = 0
    /// Plan item 2.3: capture on vs off for Instruments. Persisted so "off" also holds from launch,
    /// before the SDK's `sendEvent` swizzle is ever installed (a clean baseline).
    @AppStorage("behaviorCaptureEnabled") private var captureEnabled = true

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    HStack {
                        Button("Collect signals") { Task { await collect() } }
                            .buttonStyle(.borderedProminent)
                        Button("Copy JSON") { UIPasteboard.general.string = signalsJSON }
                            .buttonStyle(.bordered)
                    }

                    // Diagnostic for plan item 2.1: does iOS reset the IDFV when this app is deleted?
                    Text("identifierForVendor: \(UIDevice.current.identifierForVendor?.uuidString ?? "nil")")
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)

                    Text(signalsJSON)
                        .font(.system(.footnote, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                        .background(.quaternary, in: .rect(cornerRadius: 8))

                    Divider()

                    HStack {
                        Button("Run App Attest") { Task { await attest() } }
                            .buttonStyle(.bordered)
                        Button("Copy attestation") { UIPasteboard.general.string = attestExport }
                            .buttonStyle(.bordered)
                            .disabled(attestExport.isEmpty)
                    }
                    if !attestStatus.isEmpty {
                        Text(attestStatus)
                            .font(.footnote)
                            .textSelection(.enabled)
                    }

                    Divider()

                    Toggle("Behavior capture", isOn: $captureEnabled)
                        .onChange(of: captureEnabled) { _, enabled in
                            if enabled { DeviceTrust.startBehaviorCapture() } else { DeviceTrust.stopBehaviorCapture() }
                        }
                    Text("Gestures captured: \(gestureCount)")
                    HStack {
                        Button("Refresh behavior snapshot") {
                            gestureCount = DeviceTrust.behaviorSnapshot().gestures.count
                        }
                        .buttonStyle(.bordered)
                        Button("Copy behavior JSON") { copyBehavior() }
                            .buttonStyle(.bordered)
                    }
                }
                .padding()
            }
            .navigationTitle("DeviceTrustKit")
            .task {
                if captureEnabled { DeviceTrust.startBehaviorCapture() }
                await collect()
            }
        }
    }

    private func collect() async {
        let signals = await DeviceTrust.collectSignals()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        signalsJSON = (try? encoder.encode(signals)).flatMap { String(data: $0, encoding: .utf8) } ?? "encoding failed"
    }

    /// Plan item 2.3: the raw behavior snapshot as JSON, for saving under docs/signal-dumps/.
    private func copyBehavior() {
        let snapshot = DeviceTrust.behaviorSnapshot()
        gestureCount = snapshot.gestures.count
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        UIPasteboard.general.string = (try? encoder.encode(snapshot))
            .flatMap { String(data: $0, encoding: .utf8) } ?? "encoding failed"
    }

    private func attest() async {
        // In production the challenge comes from your server, single use.
        let challenge = Data(UUID().uuidString.utf8)
        do {
            let result = try await DeviceTrust.attest(challenge: challenge)
            attestStatus = "Attested key \(result.keyID.prefix(12))… (\(result.attestationObject.count) bytes). Send it to the server for verification."
            let export: [String: String] = [
                "status": attestStatus,
                "keyID": result.keyID,
                "challengeBase64": challenge.base64EncodedString(),
                "attestationObjectBase64": result.attestationObject.base64EncodedString(),
            ]
            let data = try JSONSerialization.data(withJSONObject: export, options: [.prettyPrinted, .sortedKeys])
            attestExport = String(decoding: data, as: UTF8.self)
        } catch DeviceTrustError.appAttestUnsupported {
            attestStatus = "App Attest is not supported here (always the case on the simulator)."
            attestExport = attestStatus
        } catch {
            attestStatus = "App Attest failed: \(error.localizedDescription)"
            attestExport = attestStatus
        }
    }
}
