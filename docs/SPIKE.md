# DeviceTrustKit: spike description

A small iOS SDK that collects **device-integrity, identity and behavior signals** for fraud
prevention. Built as a learning spike to get hands-on with the parts of mobile SDK work
I had not done before, so I can talk about them from experience rather than theory.

## Why this spike

My background is 15+ years of native iOS, the last seven in banking apps (ABN AMRO,
Xapo Bank, Rabobank): authentication, onboarding and payments flows, Keychain storage,
SSL pinning, jailbreak checks and pentest remediation. What I had *not* done:

| Gap | What the spike does about it |
|---|---|
| Shipping a library to **external** developers (API design, binary size, backward compatibility) | Ships as an XCFramework with library evolution, a deliberately tiny public API and a versioned signal schema; CI reports binary size |
| Hooking / instrumentation detection (Frida) and reverse-engineering mindset | Dyld-image and frida-server port probes, tested against my own app with Frida Gadget embedded |
| App Attest / DeviceCheck | Key generation, attestation and per-request assertions |
| Device identity that survives reinstalls | Keychain install ID compared with `identifierForVendor` |
| Behavior biometrics data collection | Touch capture via `UIWindow.sendEvent` swizzling, low-rate CoreMotion |
| Using AI to speed up investigation | Signal dumps across simulator / device / iOS versions, compared with Claude Code |

## Design decisions

1. **Signals, not verdicts.** The SDK never returns `isJailbroken: Bool`. Any on-device
   decision can be hooked and flipped (by the very tools it tries to detect), so the SDK
   reports raw indicators and the server scores them with context it trusts.
2. **App Attest is the root of trust.** The other probes are best-effort and bypassable;
   an App Attest assertion is signed in the Secure Enclave and verified against Apple,
   so the server can tell whether the signals came from a genuine instance of the app.
3. **Tiny public surface.** `DeviceTrust` exposes collect / attest / assertion / behavior
   capture and nothing else. Every public symbol is a compatibility promise to every
   app that integrates the SDK.
4. **Additive schema.** `DeviceSignals.schemaVersion` only ever grows; fields are added,
   never renamed or removed.
5. **Testable probes.** Every system call goes through `ProbeEnvironment`, so each probe
   is a pure function with injected fakes (9 Swift Testing tests, including a
   parameterized hooking-image test).
6. **Privacy and battery first in behavior capture.** Touch samples keep timing,
   pressure and contact size only, never coordinates or content. Motion is pull-based at
   10 Hz instead of a 100 Hz handler.
7. **Integration burden stays visible.** App Attest needs an entitlement on the *host
   app*, which an SDK cannot carry. That is documented as an integration step, not hidden.

## Signals collected (schema v1)

| Field | Source |
|---|---|
| `jailbreakIndicators` | Rootless (`/var/jb`) and classic jailbreak paths, sandbox write test, `DYLD_INSERT_LIBRARIES` |
| `hookIndicators` | Loaded dyld images matching Frida / Substrate / ElleKit / libhooker / TweakInject / Cycript; frida-server port 27042 |
| `debuggerAttached` | `sysctl` `P_TRACED` flag |
| `isSimulator` | Compile-time target + `SIMULATOR_MODEL_IDENTIFIER` |
| `repackagingIndicators` | `embedded.mobileprovision` present; `LC_ENCRYPTION_INFO_64.cryptid == 0` |
| `screenCaptured` | Scene capture state (iOS 17+) / `UIScreen.isCaptured` |
| `installID`, `reinstallDetected` | Keychain (this-device-only) vs `identifierForVendor` |
| `hardwareModel`, `osVersion`, `sdkVersion` | Context the server needs to interpret the rest |

## Findings so far

- **False positive on the simulator:** `jailbreakIndicators` reports `path:/usr/sbin/sshd`
  on the iOS Simulator, because the simulator sees the host Mac's filesystem and macOS
  ships `sshd`. Exactly why the server must weigh path hits together with `isSimulator`
  and build context instead of trusting any single indicator.
- **Repackaging indicators are context-dependent:** development builds legitimately carry
  `embedded.mobileprovision` and an unencrypted binary; only in an App Store build do they
  point to re-signing or a decrypted dump.
- **SwiftPM + XCFramework quirk:** `xcodebuild archive` of a package product produces a
  `.framework` with no `Modules/` folder, so consumers get `no such module`. The build
  script copies the generated `.swiftmodule` (public `.swiftinterface` only) into each slice,
  verified by type-checking an external consumer against both slices.
- **Binary size (v0.1.0):** 148 KB for the device slice (arm64), 276 KB for the simulator
  slice (arm64 + x86_64), with library evolution on.

## Talking points this gives me

- Where each probe produces false positives (simulator, MDM-managed devices, debug builds)
  and why that pushes scoring server-side.
- How an attacker would bypass each check (hooking the probe itself, renaming the gadget,
  changing the frida-server port) and why App Attest, string obfuscation and inlining matter.
- Why keychain persistence after uninstall is a platform behavior to re-verify on each
  iOS release, not a guarantee.
- How I'd evolve the API without breaking integrators: additive schema, library evolution,
  semantic versioning.
