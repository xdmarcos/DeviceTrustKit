# DeviceTrustKit

A small iOS SDK that collects device-integrity, identity and behavior signals for fraud
prevention: jailbreak and hooking (Frida) indicators, debugger and simulator detection,
repackaging signals, a reinstall-resistant install ID, App Attest, and privacy-safe touch
and motion capture.

It reports **signals, not verdicts**: scoring belongs on the server.

- What it is and why: [docs/SPIKE.md](docs/SPIKE.md)
- Plan and status: [docs/PLAN.md](docs/PLAN.md)

## Usage

```swift
import DeviceTrustKit

DeviceTrust.startBehaviorCapture()                       // once, at launch
let signals = await DeviceTrust.collectSignals()         // send to your server
let attestation = try await DeviceTrust.attest(challenge: serverChallenge)
```

DeviceTrustKit is a **dynamic** framework: in the host app, set it to **Embed & Sign**
(Frameworks, Libraries, and Embedded Content), or the app crashes at launch on a real device.

Host apps that use App Attest need the `com.apple.developer.devicecheck.appattest-environment`
entitlement on **their own** target.

## Working on it

| To… | Open / run |
|---|---|
| Edit the SDK and run tests | Open `Package.swift` in Xcode, scheme **DeviceTrustKit**, ⌘U |
| Run the demo app | Open `DemoApp/DemoApp.xcodeproj`, scheme **DemoApp** (the package sources are editable from there too) |
| Tests from the terminal | `xcodebuild test -scheme DeviceTrustKit -destination 'platform=iOS Simulator,name=iPhone 18 Pro'` |
| Build the XCFramework | `./scripts/build-xcframework.sh` (output in `build/xcframework/`) |

Requirements: built and tested with Xcode 27.2 locally and Xcode 26.6 in CI (Swift 6 language mode); iOS 16+ for the SDK, iOS 17+ for the demo app.
