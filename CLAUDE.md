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
- Binary size v0.1.0: 148 KB device slice, 276 KB simulator slice.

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

## State at handoff (2026-12-06)

- Done and verified on device (iPhone 11 Pro Max, iOS 26.7.3, unless noted): 1.1-1.6, 2.1 reinstall,
  2.2 App Attest (both phones), 2.4 XCFramework, 2.5 CI, 2.6 screen capture; second device/iOS
  (iPhone 16 Pro Max, iOS 27.2.1: dumps identical except model and OS, reinstall re-verified);
  publish; Go verifier (`verifier/`, run `go test ./...` there; Go installed with Homebrew).
- **1.6 completed this session (2026-12-06).** Memory-scan hook detection, both false positives
  fixed, compact address-free indicator format, and the 3-line Frida bypass. All in SPIKE.md
  Findings and PLAN.md. 27 tests pass. New dumps: `docs/signal-dumps/iphone11-ios26-*-memscan*.json`
  (homescreen, xcode, frida, and `-compact` variants), `…-frida-bypassed.json`. Install IDs in all
  dumps are truncated to the first block (e.g. `E5851C63…`); keep doing that, never full UUIDs.
- **Frida setup** (gitignored under `DemoApp/Frida/`): `.venv` (frida 17.31.0), `FridaGadget.dylib`.
  Attack run: `source DemoApp/Frida/.venv/bin/activate` then
  `frida -U -f dev.xdmgz.devicetrustkit.demo --aux "gadget=(string)$PWD/DemoApp/Frida/FridaGadget.dylib"`.
  Note Frida 17 dropped static `Module.getExportByName`; use `Process.getModuleByName(...).getExportByName`.
  The `Debug-Frida` scheme/config embeds the gadget but crashes from the home screen on iOS 26
  (gadget needs a debugger) — use the `frida -U -f` path above, not the embedded build.
- DemoApp has *Copy attestation* (JSON: keyID, challenge, attestation object, base64). Feed it to
  `go run ./cmd/verify-attestation -app-id <team>.<bundle id>` within ~3 days of capture.
- **Unpushed:** at this handoff local `main` was ~8 commits ahead of `origin/main`. Check
  `git status -sb` and push when ready; CI runs the verifier job and the Swift tests.
- Optional App Attest follow-ups: assertions (`generateAssertion` + counter), persisting the key ID.
- **Next, in order:**
  1. **2.3 behavior capture + Instruments** — the last unstarted SDK item. Start by reading
     `Behavior/BehaviorCapture.swift` and proposing what to capture before any device step.
  2. **AI-assisted dump comparison** across all of `docs/signal-dumps/`. Frida + bypassed dumps now
     present; **still missing a simulator dump** — capture one first.
  3. The Publish "Findings" lines.
- The DemoApp shows `identifierForVendor` (added for the 2.1 diagnosis). Keep it: it's useful
  for future identity checks.
- Xcode workspaces/schemes: open the repo-root folder as a workspace for package tests
  (`RunAllTests`), the DemoApp project for the app. Workspace ids change per session — list first.
  Active scheme for the app build this session was `DemoApp`, destination xdmProMax11 (physical;
  the user runs device steps by hand).
