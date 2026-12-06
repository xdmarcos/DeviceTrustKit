# DeviceTrustKit: working notes for Claude Code

A learning spike: a small iOS SDK that collects device-integrity, identity and behavior signals
for fraud prevention. Read these first, in this order:

1. `docs/PLAN.md`: the checklist and **the source of truth for status**. Tick items there when
   they are verified, with date, device and iOS version.
2. `docs/SPIKE.md`: why the spike exists, design decisions, signals table, and **Findings**
   (every bug or surprise found on a real device goes there).
3. `README.md`: integration notes for host apps.

Personal context (learning goals, interview use, devices) lives in `CLAUDE.local.md`
(gitignored). Read it too if present.

## How we work

- **Step by step.** Do one plan item at a time. Tell the user exactly what to do on the device,
  wait for the pasted result (usually the JSON from *Copy JSON*), then interpret it.
- **Ask before changing SDK code** when a device result reveals a bug: explain the cause, propose
  the fix, wait for a yes. Then fix, add a regression test, run the tests, record the finding.
- **Device results are evidence.** Save each pasted JSON under `docs/signal-dumps/<descriptive-name>.json`
  and reference it from PLAN.md / SPIKE.md.
- **Commit locally only when asked, never push without an explicit "push".** Commit messages end
  with the Claude co-author line. Split commits by plan item.
- Never claim something was verified on device unless the user pasted the result.

## Xcode: use the Xcode plugin, not the shell

Use the `xcode-integration` MCP tools (XcodeListWorkspaces, BuildProject, RunAllTests, ...).
Fall back to `xcodebuild` only for things the plugin can't do (e.g. `scripts/build-xcframework.sh`),
and say so.

- **Package tests:** open the repo root folder as a workspace (`XcodeOpenWorkspace` with the
  folder path, not `Package.swift`) and run `RunAllTests` there. Running tests from the DemoApp
  project runs 0 tests.
- **Demo app:** `DemoApp/DemoApp.xcodeproj`. Workspace ids change per session: list them first.
- The plugin's device interaction only drives simulators. On physical iPhones the user runs
  the steps by hand (⌘R in Xcode, delete the app, etc.).
- SourceKit sometimes reports "No such module 'Testing'" or "No such module 'DeviceTrustKit'"
  in the editor. It's spurious when the plugin build and tests succeed.

## Project facts

- SwiftPM package, `.dynamic` library product, iOS 16+, Swift 6 language mode.
- `sdkVersion` 0.2.0 (`CHANGELOG.md`). Bump it whenever a probe's coverage or output format
  changes, not only the API; a test checks the newest CHANGELOG entry matches it.
  Tested with Xcode 27.2 locally and Xcode 26.6 in CI (`.github/workflows/ci.yml`, `macos-latest`).
- **Project format:** Xcode 27's `project.xcproj` (not `project.pbxproj`). It was regenerated
  from the Xcode template with the plugin; don't hand-write it. Change settings with the plugin's
  build-setting and entitlement tools.
- DemoApp target: iPhone only, iOS 17.0, bundle id `dev.xdmgz.devicetrustkit.demo`, development
  team set, App Attest entitlement (development) in `DemoApp/DemoApp/DemoApp.entitlements`,
  local package reference `../../DeviceTrustKit`, DeviceTrustKit **Embed & Sign** (without it the
  app crashes at launch on device; the simulator hides this).
- Tests: Swift Testing in `Tests/DeviceTrustKitTests/ProbeTests.swift` and `BehaviorTests.swift`,
  40 test cases, all passing.
  Every system call goes through `ProbeEnvironment` so probes are pure and fakeable.
- Code map:
  - `Sources/DeviceTrustKit/DeviceTrust.swift`: the whole public API, plus an internal
    `collectSignals(environment:identity:...)` seam for tests.
  - `Probes/ProbeEnvironment.swift`: live system calls, `Sysctl`, `Sockets`, `MachOInspector`.
  - `Probes/IntegrityProbes.swift`: jailbreak, hook, environment and screen-capture probes.
    `HookProbe.unknownCodeIndicators` builds the `hidden-macho:`/`unbacked-exec:` strings.
  - `Probes/MemoryScan.swift`: live memory walk for the hook probe (`executableRegions`,
    `knownCodeRanges`, `knownImageUUIDs`, `identity` reading LC_ID_DYLIB + LC_UUID from a header).
  - `Identity/DeviceIdentity.swift`: Keychain install ID, `DeviceIdentity.resolve`, and
    `LaunchIdentity` (resolves once per process).
  - `Behavior/BehaviorCapture.swift`: pure `GestureTracker` (touch events → one `GestureSample`
    per finger, `PoseStats` at touch-down; tested with fake fingers) plus the UIKit glue
    (`UIWindow.sendEvent` swizzle, `event.touches(for: window)`).
  - `Identity/AppAttest.swift`, `Signals.swift` (schema v1).
- Binary size: v0.1.0 148 KB device / 276 KB simulator slice; v0.2.0 184 KB / 328 KB (CI, 2026-12-06).

## Findings so far (details in SPIKE.md)

1. Dynamic SDK not embedded: crash at launch on device only.
2. Xcode runs inject libraries via `DYLD_INSERT_LIBRARIES`, so `dyld-insert-libraries` shows up
   as a jailbreak indicator in debug runs (gone from the home screen).
3. cryptid probe read image 0 instead of the `MH_EXECUTE` image: fixed, tested, verified.
4. `reinstallDetected` was consumed by the first collect after a reinstall: fixed with
   `LaunchIdentity`, tested, verified on device.
5. Simulator false positive: `path:/usr/sbin/sshd` (the simulator sees the Mac's filesystem).
6. Frida on stock iOS 26 needs its own debugger; the injected gadget is invisible to the
   dyld-image and port checks. A memory-scan probe (`hidden-macho:`/`unbacked-exec:`) finds it.
   Two false positives, only on real hardware: `dyld_sim` (simulator, skipped there) and
   `libobjc-trampolines.dylib` (device, libobjc remaps its first pages); fixed by matching the
   region's LC_UUID against loaded images, not by name. A 3-line Frida hook on the exported
   `HookProbe.indicators` empties `hookIndicators` anyway: the case for server-side scoring.
7. Behavior capture (2.3): the raw per-event stream was mostly `moved`/`stationary` noise, one
   scroll evicted every tap, `force` is always 0, timestamps leaked boot time. Reworked to one
   `GestureSample` per finger; ~23x smaller, taps kept, pose spread separates hand from desk.
   Instruments: 0.26% of CPU samples, no measurable power difference; the accelerometer read
   now happens only at touch-down.
8. Dump comparison: a Frida-bypassed report equalled an old-SDK report (probe changed under the
   same `sdkVersion`) -> 0.2.0 + CHANGELOG + test. "Debugger without `dyld-insert-libraries`" marks
   a non-Xcode debugger. No distribution-build (TestFlight/App Store) dump exists yet.

## State at handoff (2026-12-06, end of day)

- **Every PLAN.md item is ticked**, all pushed (`main` = `origin/main` at the handoff commit),
  CI green (Swift tests, XCFramework, Go verifier). Verified on device (iPhone 11 Pro Max,
  iOS 26.7.3, unless noted): 1.1-1.6, 2.1-2.6, both iPhones for reinstall and App Attest, the
  dump comparison, the Publish "In short" block at the top of SPIKE.md Findings.
- **Evidence:** `docs/signal-dumps/` (install IDs truncated to the first block, e.g. `E5851C63…`;
  keep doing that). Behavior: `…-behavior-{before,after}-*.json`, `…-behavior-instruments.md`
  (the `.trace` files stay outside the repo, `~/Desktop/dtk-traces/`; their `-off` files hold two
  runs, run 2 is the real "off"). Simulator: `simulator-ios27-xcode.json`.
- **DemoApp:** *Copy JSON*, *Copy attestation* (feed to `go run ./cmd/verify-attestation -app-id
  <team>.<bundle id>` within ~3 days), *Copy behavior JSON*, a persisted *Behavior capture* toggle
  (off + relaunch = swizzle never installed, the clean Instruments baseline), and
  `identifierForVendor` (keep it).
- **Instruments:** Xcode 27.2 has Power Profiler, not Energy Log. Read traces with `xctrace show`;
  `xctrace symbolicate` resolves SDK frames only partly, so use `atos -o <Release dSYM> -l <load
  address>` (load address = frame address minus its `+offset`).
- **Frida setup** (gitignored under `DemoApp/Frida/`): `.venv` (frida 17.31.0), `FridaGadget.dylib`.
  `source DemoApp/Frida/.venv/bin/activate`, then
  `frida -U -f dev.xdmgz.devicetrustkit.demo --aux "gadget=(string)$PWD/DemoApp/Frida/FridaGadget.dylib"`.
  Frida 17: use `Process.getModuleByName(...).getExportByName`. The `Debug-Frida` embedded build
  crashes from the home screen on iOS 26; use the `frida -U -f` path.
- **Simulator taps:** the plugin's device-interaction session expired before a subagent could use
  it; asking the user to click in the Simulator and reading `xcrun simctl pbpaste` was quicker.
- **Optional follow-ups (not in the plan):** App Attest assertions (`generateAssertion` + counter)
  in the SDK and the Go verifier; a TestFlight build to get the missing distribution-build
  baseline for `repackagingIndicators`; bump `actions/checkout`/`actions/setup-go` in `ci.yml`
  (CI warns they target the deprecated Node 20).
- Xcode: open the repo-root folder as a workspace for package tests (`RunAllTests`), the DemoApp
  project for the app. Workspace ids change per session: list first. The DemoApp destination was
  switched back to xdmProMax11 after the simulator dump.
