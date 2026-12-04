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
    @State private var touchCount = 0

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

                    Button("Run App Attest") { Task { await attest() } }
                        .buttonStyle(.bordered)
                    if !attestStatus.isEmpty { Text(attestStatus).font(.footnote) }

                    Divider()

                    Text("Touches captured: \(touchCount)")
                    Button("Refresh behavior snapshot") {
                        touchCount = DeviceTrust.behaviorSnapshot().touches.count
                    }
                    .buttonStyle(.bordered)
                }
                .padding()
            }
            .navigationTitle("DeviceTrustKit")
            .task {
                DeviceTrust.startBehaviorCapture()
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

    private func attest() async {
        // In production the challenge comes from your server, single use.
        let challenge = Data(UUID().uuidString.utf8)
        do {
            let result = try await DeviceTrust.attest(challenge: challenge)
            attestStatus = "Attested key \(result.keyID.prefix(12))… (\(result.attestationObject.count) bytes). Send it to the server for verification."
        } catch DeviceTrustError.appAttestUnsupported {
            attestStatus = "App Attest is not supported here (always the case on the simulator)."
        } catch {
            attestStatus = "App Attest failed: \(error.localizedDescription)"
        }
    }
}
