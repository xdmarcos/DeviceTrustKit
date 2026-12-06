# DeviceTrustKit: plan

Two weekends. Status as of 2026-11-29: scaffold done (package, probes, tests, demo app,
XCFramework script, CI); everything below marked `[x]` is built and verified.

## Weekend 1: integrity probes and SDK packaging

- [x] **1.1 Package skeleton.** SwiftPM package (`.dynamic` library product, iOS 16+, Swift 6
      language mode), `DeviceSignals` schema v1, public `DeviceTrust` API.
- [x] **1.2 Probes.** Jailbreak (rootless + classic paths, sandbox write, `DYLD_INSERT_LIBRARIES`),
      hooking (dyld images, frida-server port), debugger (`P_TRACED`), simulator, repackaging
      (`embedded.mobileprovision`, `cryptid`).
- [x] **1.3 Tests.** `ProbeEnvironment` injection; 17 Swift Testing test cases (incl. Mach-O parsing and reinstall regressions), all passing on the
      iOS Simulator.
- [x] **1.4 Demo app.** `DemoApp/DemoApp.xcodeproj`: shows signals as JSON, copy button, App
      Attest button, touch counter. Runs on the simulator.
- [x] **1.5 Debugger check.** Run the demo from Xcode (LLDB attached) and confirm
      `debuggerAttached: true`; launch it from the home screen and confirm `false`.
      Verified 2026-12-04 on an iPhone 11 Pro Max, iOS 26.7.3 (`docs/signal-dumps/device-*.json`).
      Surfaced two findings (see SPIKE.md): an Xcode-run false positive and a cryptid probe bug.
- [x] **1.6 Frida Gadget test (own app only, no jailbreak needed).**
      1. Download `frida-gadget-<version>-ios-universal.dylib.gz` from the Frida GitHub releases,
         `gunzip` it and save it as `DemoApp/Frida/FridaGadget.dylib` (gitignored).
      2. In Xcode, add it to the DemoApp target under *Frameworks, Libraries, and Embedded
         Content* as **Embed & Sign**. Use it in a Debug build only, never Release.
      3. Run on a real device. The gadget's default config waits for a client: run
         `frida -U Gadget` on the Mac to let the app continue.
      4. Collect signals. Expect `image:FridaGadget.dylib` and `port:27042` in `hookIndicators`.
      5. Try a bypass: hook `HookProbe.indicators` from the Frida REPL to return an empty array.
         Write down how easy it was; that is the argument for server-side scoring and App Attest.
      Progress 2026-12-06 (iPhone 11 Pro Max, iOS 26.7.3, Frida 17.31.0): steps 3-4 do not work
      as written on iOS 26 (the gadget needs Frida's debugger; see SPIKE.md); `frida -U -f` with
      `--aux gadget=…` injects it instead, invisible to the name and port checks. The new
      memory-scan check reports it (`hidden-macho:dylib:FridaGadget.dylib`) and is clean on a
      normal launch (`docs/signal-dumps/iphone11-ios26-{homescreen,frida}-memscan.json`).
      Compact format verified the same day (no addresses, one `unbacked-exec` summary):
      `docs/signal-dumps/iphone11-ios26-{homescreen,xcode,frida}-memscan-compact.json`.
      Step 5 done 2026-12-06: `HookProbe.indicators` is an exported symbol; a 3-line Frida
      `Interceptor.attach` swapping the return for `_swiftEmptyArrayStorage` empties
      `hookIndicators` with the gadget still mapped, while `debuggerAttached` stays `true`
      (`docs/signal-dumps/iphone11-ios26-frida-bypassed.json`). The lesson: score server-side,
      bind to an App Attest assertion. 1.6 complete.

## Weekend 2: identity, attestation, behavior, distribution

- [x] **2.1 Reinstall detection on device.** Install, collect (note `installID`), delete the app,
      reinstall, collect again. Expect the same `installID` and `reinstallDetected: true`.
      2026-12-04: `installID` survived, IDFV changed, but the flag read `false`: SDK bug (see
      SPIKE.md), fixed with a per-launch cache. Verified after the fix: same `installID`, new IDFV,
      `reinstallDetected: true` on repeated collects (iPhone 11 Pro Max, iOS 26.7.3).
      Plain relaunch (no delete) reports `false` with the same `installID`: verified 2026-12-04
      (iPhone 16 Pro Max, iOS 27.2.1; `docs/signal-dumps/iphone16-ios27-homescreen.json`).
      Delete and reinstall re-verified on iOS 27.2.1 (iPhone 16 Pro Max): same `installID`,
      `reinstallDetected: true` (`docs/signal-dumps/iphone16-ios27-after-reinstall.json`).
- [x] **2.2 App Attest on device.** Set your development team on the DemoApp target (the
      entitlement is already in `DemoApp.entitlements`), run on a real device, tap *Run App Attest*.
      Verified 2026-12-04 (iPhone 16 Pro Max, iOS 27.2.1): key generated and attested, 5933-byte
      attestation object (`docs/signal-dumps/iphone16-ios27-app-attest.txt`). Also verified on iPhone
      11 Pro Max, iOS 26.7.3 (5770 bytes, `docs/signal-dumps/iphone11-ios26-app-attest.json`).
      Full export for the verifier: `docs/signal-dumps/iphone16-ios27-app-attest.json`.
- [x] Optional: a Go verifier for the attestation object (covers the posting's Go
      nice-to-have). Until a server verifies it, the object proves nothing.
      Done 2026-12-04: `verifier/` (standard library only, Go 1.27.4). Apple's nine checks plus
      COSE key == leaf key; both device attestations verify, tests cover a replayed challenge,
      another app, wrong environment, another key ID, expired leaf, truncated and tampered data.
      Not done: assertions (per-request `generateAssertion` + counter), receipt / fraud metric.
- [x] **2.3 Behavior capture.** Tap around the demo, refresh the snapshot, check touch samples.
      Measure battery/CPU cost with Instruments (Energy Log, Time Profiler) and record the numbers.
      Progress 2026-12-06 (iPhone 11 Pro Max, iOS 26.7.3): DemoApp gained *Copy behavior JSON*.
      "Before" dumps with the unchanged SDK: `docs/signal-dumps/iphone11-ios26-behavior-before-taps.json`
      and `…-before-scroll.json`. The raw stream is mostly `moved`/`stationary` noise, one scroll
      evicts every tap, `force` is always 0, and timestamps leak boot time (SPIKE.md Findings).
      Rework done 2026-12-06: one `GestureSample` per finger (relative start, duration, move
      count, path length, net displacement, max radius/force, cancelled), `stationary` repeats
      dropped, 200 gestures + `droppedGestures`, pose statistics at touch-down, `drain()`;
      11 new tests (38 total, all passing).
      Verified on device 2026-12-06 (iPhone 11 Pro Max, iOS 26.7.3):
      `docs/signal-dumps/iphone11-ios26-behavior-after-{taps,scroll,desk}.json`. Every tap kept
      through a scroll, held finger = one gesture, scroll payload ~23x smaller (2.9 KB vs 65 KB),
      pose spread 0.0009 g on a desk vs 0.03-0.13 g in a hand.
      Instruments 2026-12-06 (same phone, Release build, capture on vs off via the DemoApp toggle;
      Xcode 27.2 has no Energy Log, so Power Profiler): the SDK's own touch work is 10 of 3904
      Time Profiler samples (0.26%, ~10 ms CPU in a 23 s tap+scroll run); power shows no
      difference above noise (7.9 vs 8.1 %/h system, app CPU impact 0.1 both, display dominates).
      Numbers: `docs/signal-dumps/iphone11-ios26-behavior-instruments.md`. 2.3 complete.
- [x] **2.4 XCFramework.** `scripts/build-xcframework.sh`: device + simulator slices, library
      evolution, `Modules/` fix, size report. Verified by type-checking an external consumer.
- [x] **2.5 CI.** `.github/workflows/ci.yml`: tests on the iOS Simulator, builds the XCFramework
      and prints binary size. First GitHub run passed on 2026-12-04 (`macos-latest` runner:
      Xcode 26.6, iPhone 17 Pro simulator), so the package builds and tests on Xcode 26 as well as 27.2.
- [x] **2.6 Screen capture.** Start a screen recording on device and confirm `screenCaptured: true`.
      Verified 2026-12-04 (iPhone 11 Pro Max, iOS 26.7.3; `docs/signal-dumps/device-screen-recording.json`).

## AI-assisted investigation (run alongside both weekends)

- [x] Dump `DeviceSignals` JSON (Copy JSON button) from: the simulator, a real device from Xcode,
      a real device from the home screen, the Frida Gadget build, and two iOS versions if available.
      2026-12-04: second device and iOS version done: iPhone 16 Pro Max, iOS 27.2.1, from Xcode
      and from the home screen (`iphone16-ios27-xcode.json`, `iphone16-ios27-homescreen.json`).
      Identical to iOS 26.7.3 except model and OS version. Frida dumps added with 1.6
      (`iphone11-ios26-frida-*.json`). Simulator added 2026-12-06: iPhone 17 simulator, iOS 27.2,
      run from Xcode with the debugger (`simulator-ios27-xcode.json`). All dumps captured (the
      embedded Frida Gadget build crashes on iOS 26, so the Frida dumps use `frida -U -f`; see 1.6).
- [x] Save the dumps in `docs/signal-dumps/` and ask Claude Code to compare them and explain
      every difference. Record in `docs/SPIKE.md` (Findings) what it caught, including anything
      I would have missed.
      Done 2026-12-06: comparison table in SPIKE.md Findings. New catches: a Frida-bypassed report
      equals an old-SDK report (probe changed under the same `sdkVersion`); "debugger without
      `dyld-insert-libraries`" marks a non-Xcode debugger; the simulator has empty repackaging
      indicators; no distribution-build baseline exists. Follow-up done: `sdkVersion` 0.2.0 with
      `CHANGELOG.md` and a test that keeps them in step.

## Publish

- [x] Create a public GitHub repo (github.com/xdmarcos/DeviceTrustKit), push, check the CI run passes (2026-12-04).
- [x] Add 2-3 lines and the repo link to the "Findings" section in `docs/SPIKE.md`, and use the
      repo as evidence in applications and interviews (mobile SDK / device-integrity roles).
      Done 2026-12-06: "In short" block at the top of SPIKE.md Findings. Visible on GitHub once
      the local commits are pushed.

## Out of scope for the spike

Android SDK, Play Integrity, the Web SDK / WebView session linking, string obfuscation,
server-side scoring. Mention them in interviews as the next steps, not as done work.
