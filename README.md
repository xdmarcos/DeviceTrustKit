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
let behavior = DeviceTrust.drainBehaviorSnapshot()       // gestures since the last drain
let attestation = try await DeviceTrust.attest(challenge: serverChallenge)
```

DeviceTrustKit is a **dynamic** framework: in the host app, set it to **Embed & Sign**
(Frameworks, Libraries, and Embedded Content), or the app crashes at launch on a real device.

Host apps that use App Attest need the `com.apple.developer.devicecheck.appattest-environment`
entitlement on **their own** target.

## Scoring on the server

Every on-device check can be patched away by an attacker who controls the process, so weigh
signals together and against things the client cannot forge. Some rules this spike verified
on real devices (details in [docs/SPIKE.md](docs/SPIKE.md)):

- **A debugger in a production build is high risk on its own.** On iOS 26, Frida on a
  non-jailbroken device only runs under its own debugger (`frida -U -f`), and the gadget it
  injects is invisible to dyld. `debuggerAttached: true` can be the only client signal left.
- **A debugger needs a development-signed app** (`get-task-allow`). An App Store build cannot be
  debugged, so an attacker must re-sign it with their own team. App Attest's App ID hash then no
  longer matches yours, and your server rejects the attestation. Treat a missing or failed
  attestation together with `debuggerAttached` as tampering.
- **`hookIndicators`**: `image:` and `port:` catch dyld-loaded hooking libraries;
  `hidden-macho:` (a Mach-O image in executable memory that dyld does not list) catches a
  debugger-injected one (`hidden-macho:<type>[:<name>]+<KB>K`; the name is a hint only, an
  attacker chooses it). `unbacked-exec:<count>x+<KB>K` summarises other executable memory
  outside known code: weaker evidence alone, score it, don't block on it. Under Frida it is
  large (hundreds of regions, tens of MB). Indicators never carry memory addresses.
- **Context changes meaning.** Development builds carry `embedded-provisioning-profile` and
  `unencrypted-main-binary`; Xcode runs add `dyld-insert-libraries`. Judge them against the
  build you shipped, not in isolation.

## Working on it

| To… | Open / run |
|---|---|
| Edit the SDK and run tests | Open `Package.swift` in Xcode, scheme **DeviceTrustKit**, ⌘U |
| Run the demo app | Open `DemoApp/DemoApp.xcodeproj`, scheme **DemoApp** (the package sources are editable from there too) |
| Tests from the terminal | `xcodebuild test -scheme DeviceTrustKit -destination 'platform=iOS Simulator,name=iPhone 18 Pro'` |
| Build the XCFramework | `./scripts/build-xcframework.sh` (output in `build/xcframework/`) |

Requirements: built and tested with Xcode 27.2 locally and Xcode 26.6 in CI (Swift 6 language mode); iOS 16+ for the SDK, iOS 17+ for the demo app.
