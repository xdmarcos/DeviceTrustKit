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
  Tested with Xcode 27.2 locally and Xcode 26.6 in CI (`.github/workflows/ci.yml`, `macos-latest`).
- **Project format:** Xcode 27's `project.xcproj` (not `project.pbxproj`). It was regenerated
  from the Xcode template with the plugin; don't hand-write it. Change settings with the plugin's
  build-setting and entitlement tools.
- DemoApp target: iPhone only, iOS 17.0, bundle id `dev.xdmgz.devicetrustkit.demo`, development
  team set, App Attest entitlement (development) in `DemoApp/DemoApp/DemoApp.entitlements`,
  local package reference `../../DeviceTrustKit`, DeviceTrustKit **Embed & Sign** (without it the
  app crashes at launch on device; the simulator hides this).
- Tests: Swift Testing in `Tests/DeviceTrustKitTests/ProbeTests.swift`, 17 test cases, all passing.
  Every system call goes through `ProbeEnvironment` so probes are pure and fakeable.
- Code map:
  - `Sources/DeviceTrustKit/DeviceTrust.swift`: the whole public API, plus an internal
    `collectSignals(environment:identity:...)` seam for tests.
  - `Probes/ProbeEnvironment.swift`: live system calls, `Sysctl`, `Sockets`, `MachOInspector`.
  - `Probes/IntegrityProbes.swift`: jailbreak, hook, environment and screen-capture probes.
  - `Identity/DeviceIdentity.swift`: Keychain install ID, `DeviceIdentity.resolve`, and
    `LaunchIdentity` (resolves once per process).
  - `Identity/AppAttest.swift`, `Behavior/BehaviorCapture.swift`, `Signals.swift` (schema v1).
- Binary size v0.1.0: 148 KB device slice, 276 KB simulator slice.

## Findings so far (details in SPIKE.md)

1. Dynamic SDK not embedded: crash at launch on device only.
2. Xcode runs inject libraries via `DYLD_INSERT_LIBRARIES`, so `dyld-insert-libraries` shows up
   as a jailbreak indicator in debug runs (gone from the home screen).
3. cryptid probe read image 0 instead of the `MH_EXECUTE` image: fixed, tested, verified.
4. `reinstallDetected` was consumed by the first collect after a reinstall: fixed with
   `LaunchIdentity`, tested, verified on device.
5. Simulator false positive: `path:/usr/sbin/sshd` (the simulator sees the Mac's filesystem).

## State at handoff (2026-12-04)

- Done and verified on device: 1.5 debugger, 2.1 reinstall, 2.6 screen capture (iPhone 11 Pro Max,
  iOS 26.7.3); second device and iOS version (iPhone 16 Pro Max, iOS 27.2.1: dumps identical except
  model and OS, reinstall re-verified); 2.2 App Attest on both phones. Done: 1.1-1.4, 2.4 XCFramework,
  2.5 CI, publish, Go verifier (`verifier/`, run `go test ./...` there; Go installed with Homebrew).
- DemoApp has *Copy attestation* (JSON: keyID, challenge, attestation object, base64). Feed it to
  `go run ./cmd/verify-attestation -app-id <team>.<bundle id>` within ~3 days of capture.
- Check `git status -sb` for commits not yet pushed.
- Optional App Attest follow-ups: assertions (`generateAssertion` + counter), persisting the key ID.
- Next, in order: 1.6 Frida Gadget, 2.3 behavior capture + Instruments, the AI-assisted dump
  comparison (all of `docs/signal-dumps/`; still missing a simulator dump and the Frida dump),
  the Publish "Findings" lines.
- The DemoApp shows `identifierForVendor` (added for the 2.1 diagnosis). Keep it: it's useful
  for future identity checks.
