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
   is a pure function with injected fakes (Swift Testing: 17 test cases, including a
   parameterized hooking-image test and Mach-O parsing on a synthetic header).
6. **Privacy and battery first in behavior capture.** Touches are aggregated per gesture
   on the device (timing, move count, path length and net displacement relative to the
   gesture's own start, contact size), never absolute coordinates, content or the boot clock.
   Motion is pull-based at 10 Hz and read only at touch-down into running statistics.
   (The first version kept one sample per touch event; the device dumps in Findings show why
   that was replaced.)
7. **Integration burden stays visible.** App Attest needs an entitlement on the *host
   app*, which an SDK cannot carry. That is documented as an integration step, not hidden.

## Signals collected (schema v1)

| Field | Source |
|---|---|
| `jailbreakIndicators` | Rootless (`/var/jb`) and classic jailbreak paths, sandbox write test, `DYLD_INSERT_LIBRARIES` |
| `hookIndicators` | Loaded dyld images matching Frida / Substrate / ElleKit / libhooker / TweakInject / Cycript; frida-server port 27042; executable memory no known image accounts for (`hidden-macho:` starts with a Mach-O header, `unbacked-exec:` otherwise) |
| `debuggerAttached` | `sysctl` `P_TRACED` flag |
| `isSimulator` | Compile-time target + `SIMULATOR_MODEL_IDENTIFIER` |
| `repackagingIndicators` | `embedded.mobileprovision` present; `LC_ENCRYPTION_INFO_64.cryptid == 0` |
| `screenCaptured` | Scene capture state (iOS 17+) / `UIScreen.isCaptured` |
| `installID`, `reinstallDetected` | Keychain (this-device-only) vs `identifierForVendor` |
| `hardwareModel`, `osVersion`, `sdkVersion` | Context the server needs to interpret the rest |

## Findings so far

**In short** (code, tests and device evidence: https://github.com/xdmarcos/DeviceTrustKit):

- Real devices (iPhone 11 Pro Max on iOS 26.7.3, iPhone 16 Pro Max on iOS 27.2.1) found what
  the simulator and unit tests hid: a launch crash from a non-embedded dynamic SDK, a probe
  reading the wrong Mach-O image, a reinstall flag consumed by the first call, and false
  positives on the simulator and on hardware. Each was fixed with a regression test and
  re-verified on a device.
- On stock iOS 26, a Frida gadget injected by Frida's debugger evaded the name and port checks.
  A memory scan for executable code without a loaded image caught it, and a three-line Frida
  hook silenced the scan again. Comparing every dump with Claude Code then showed the silenced
  report matched one from the older SDK, so `sdkVersion` now moves with every probe change.
  Client signals are inputs to server-side scoring, bound to App Attest (attestations checked
  by a Go verifier), not verdicts.
- Behavior capture was redesigned from device evidence: one record per gesture instead of per
  touch event keeps every tap through a scroll, cuts the payload ~23x, separates a phone in a
  hand from one on a desk, and costs 0.26% of CPU samples with no measurable power difference.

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
- **Dynamic SDK not embedded = crash on device only:** the product is `type: .dynamic`. Adding the
  local package to the demo app linked it but did not embed it, so the first launch on a real
  iPhone crashed at startup (dyld could not load `DeviceTrustKit.framework`). The simulator hid
  this, because Xcode lets a simulator app load frameworks straight from DerivedData. Fixed with
  **Embed & Sign** (an "Embed Frameworks" copy phase with code-sign-on-copy). Lesson for an SDK
  vendor: the integration guide must say "Embed & Sign" for a dynamic framework, or ship a static
  one, and a device smoke test belongs in the release checklist.
- **Xcode runs look like injection:** launched from Xcode, the device reports
  `dyld-insert-libraries` under `jailbreakIndicators`, because Xcode injects its own debugging
  helpers (e.g. the Main Thread Checker) through `DYLD_INSERT_LIBRARIES`. Launched from the home
  screen, the indicator disappears. On a real device, a debug session and a tweak injection share
  this signal, so it only means something together with `debuggerAttached` and build context.
- **Probe bug found on device (cryptid):** the development binary is unencrypted (`otool`:
  `cryptid 0`), yet `unencrypted-main-binary` was missing in the Xcode-launched run and present in
  the home-screen run. `MachOInspector.mainBinaryCryptID()` reads `_dyld_get_image_header(0)` and
  assumes image 0 is the main executable; with libraries injected that assumption breaks, so the
  probe silently returns nothing. An attacker who injects a library would get the same blind spot.
  Unit tests could not catch it because `ProbeEnvironment` fakes the cryptid value.
  Fixed: the probe now picks the image whose Mach-O file type is `MH_EXECUTE`; new tests cover the
  selection (executable not at index 0) and the load-command parsing on a synthetic header.
  Verified on device: the Xcode-launched run now reports `unencrypted-main-binary`
  (`docs/signal-dumps/device-xcode-after-cryptid-fix.json`).
- **Identity bug found on device (reinstall flag):** after delete and reinstall, the Keychain
  `installID` survived and `identifierForVendor` changed (`054E6598…` → `D3450BF6…`), exactly as
  designed, yet the JSON said `reinstallDetected: false` (`docs/signal-dumps/device-after-reinstall.json`).
  `DeviceIdentity.resolve()` compares the stored vendor ID with the current one and then stores the
  current one, so only the first call after a reinstall sees the change. The demo collects on launch,
  so a second collect already said `false`. In a host app that collects at launch, login and payment,
  the server would only see the reinstall on the first payload.
  Fixed: `LaunchIdentity` resolves once per process and every call in that launch reports the same
  answer (an early nil IDFV, before first unlock, is not cached). New tests cover repeated calls,
  the next launch, and the nil case. Verified on device: after another delete and reinstall
  (IDFV `E1F146AF…`), repeated collects all report `true` (`docs/signal-dumps/device-after-reinstall-fixed.json`).
- **Second device and iOS version (iPhone 16 Pro Max, iOS 27.2.1):** the Xcode and home-screen
  dumps match the iOS 26.7.3 ones on every signal; only `hardwareModel` and `osVersion` differ
  (`docs/signal-dumps/iphone16-ios27-*.json`). So on iOS 27: the `P_TRACED` debugger check still
  works, Xcode 27.2 still injects through `DYLD_INSERT_LIBRARIES` (gone from the home screen), and
  the `MH_EXECUTE` cryptid lookup still parses the main binary. The `installID` differs from the
  other device, as expected for a non-synced Keychain item. A plain relaunch keeps the `installID`
  and reports `reinstallDetected: false`. Delete and reinstall on iOS 27.2.1: the Keychain
  `installID` survived (`C98D20B5…`) and `reinstallDetected: true`
  (`docs/signal-dumps/iphone16-ios27-after-reinstall.json`), so the identity design still holds on
  iOS 27. Apple does not document Keychain survival after deletion, so this stays a per-release check.
- **App Attest works on device (iPhone 16 Pro Max, iOS 27.2.1):** `generateKey` + `attestKey`
  returned a 5933-byte attestation object on the first try, so the host-app entitlement
  (development), team signing and provisioning line up. The object is CBOR: a certificate chain
  (`x5c`) up to Apple's App Attest root, plus `authData` with the RP ID hash (team ID + bundle ID),
  the counter and the public key. Only a server that checks the chain, the nonce
  (`SHA256(authData || SHA256(challenge))`), the app ID and the `appattestdevelop` vs `appattest`
  environment turns it into evidence. The demo makes a new key on every tap; a real integration
  attests once per install, stores the key ID, and then sends cheap assertions per request.
  Decoded by hand (`docs/signal-dumps/iphone16-ios27-app-attest.json`, 5930 bytes, from the demo's
  *Copy attestation* button): `fmt` `apple-appattest`, two `x5c` certificates plus a 3997-byte
  receipt (for Apple's fraud-metric API), AAGUID `appattestdevelop`, counter 0, credential ID ==
  key ID == SHA-256 of the public key, the nonce is present in the leaf certificate, and the
  RP ID hash matches team ID + bundle ID. Surprise: `authData` has the ED flag set and ends with an
  extensions map (`apple_bundle_version_01`, `apple_validation_category_01`), which the
  validation steps in Apple's docs do not mention (to re-check against the current docs). A verifier that assumes `authData` ends after
  the COSE key, or rejects the ED flag, would fail on it.
  Compared with iPhone 11 Pro Max, iOS 26.7.3 (`docs/signal-dumps/iphone11-ios26-app-attest.json`,
  5770 bytes): the same checks pass, but `authData` is the classic 164 bytes with ED clear and no
  extensions. So the extensions appear on iOS 27.2.1 / A18 and not on iOS 26.7.3 / A13; one sample
  each, so OS vs. hardware is not separated yet. The leaf certificate (Apple-signed) also carries
  the OS version (`26.7.3`, `27.2.1`) and platform (`iphoneos`): a server can compare it with the
  SDK's self-reported `osVersion`, which a hooked app could fake.
- **Go verifier (`verifier/`):** both device attestations verify against the pinned Apple App
  Attestation root (SHA-256 `1C:B9:82:3B…C9:32`, downloaded from apple.com and cross-checked with
  `openssl verify`). Three practical points: the leaf certificate is valid for about three days, so
  replay tests must pin the verification time to the capture time; the parser has to accept the
  iOS 27 authData extensions yet still reject trailing bytes; and the leaf's extended key usage is
  Apple-specific, so Go's `x509.Verify` needs `ExtKeyUsageAny`. The CBOR decoder is about 100 lines
  because Go's standard library has none.
- **Frida on stock iOS 26 needs a debugger, and its injected gadget is invisible to HookProbe
  (iPhone 11 Pro Max, iOS 26.7.3, Frida 17.31.0):**
  - Gadget embedded in the app (Debug-Frida build), launched from the home screen: crash 45 ms
    after launch in the gadget's initializer, `EXC_BREAKPOINT` at `brk #0x539`, code-signing flags
    without `CS_DEBUGGED`. Launched from Xcode: LLDB stops at the same `brk #0x539`.
  - Why (frida-gum `gum_darwin_is_debugger_mapping_enforced`, frida-core `fruity-host-session.vala`):
    on this iOS a process can no longer make its own pages executable; the gadget asks its debugger
    to map them (`brk #1337` with x1 = x2 = 1337, x3 = 3, x4/x5 = a page plan) and expects x0 = 0x1337.
    Only Frida's own LLDB client answers that. So the working path is `frida -U -f <bundle id>`,
    which launches any `get-task-allow` app under Frida's debugger and injects the gadget through it:
    no repackaging with a gadget is needed.
  - Result in that process (`docs/signal-dumps/iphone11-ios26-frida-injected.json`, `…-repl.txt`):
    `hookIndicators` and `jailbreakIndicators` empty; dyld lists 605 images and none is Frida's;
    no listener on 27042. The only signal that differs from a clean home-screen launch is
    `debuggerAttached: true`. HookProbe's image-name and port checks only cover the old
    dyld-loaded gadget; a debugger-injected one needs another detection, and server-side scoring
    must treat a debugger in a production build as high risk.
- **A memory scan catches the debugger-injected gadget; its false positives only showed up on
  real hardware (2026-12-06, iPhone 11 Pro Max, iOS 26.7.3):**
  - HookProbe now walks executable memory (`vm_region_64`) and reports regions no loaded image
    (or dyld itself) accounts for: `hidden-macho:` if the region starts with a Mach-O header,
    `unbacked-exec:` otherwise.
  - False positives fixed before trusting it: in the simulator, `dyld_sim` (a second linker no
    image list names), skipped there only; on device, `libobjc-trampolines.dylib`, whose first
    pages (header included) libobjc remaps for block trampolines. Aliases are now recognised by
    LC_UUID matching a loaded image, not by name, because the name is attacker-controlled
    (a renamed gadget is still reported, with a test). Clean home-screen launch: `hookIndicators`
    empty (`docs/signal-dumps/iphone11-ios26-homescreen-memscan.json`).
  - Under `frida -U -f` (`docs/signal-dumps/iphone11-ios26-frida-memscan.json`):
    `hidden-macho:dylib:FridaGadget.dylib@…+32K` plus 868 `unbacked-exec` regions. 863 of them
    are one contiguous block of 32K chunks, 26.9 MB, about the gadget's 28.7 MB `__TEXT`
    (apparently mapped chunk by chunk by the injector); the other few are probably Frida's
    runtime code. `debuggerAttached: true` as before.
  - The raw list is a problem in itself: 869 entries, 33 KB, and every entry leaks an ASLR
    address. Fixed the same day: no addresses, one `unbacked-exec:<count>x+<KB>K` summary,
    `hidden-macho` capped at 8 entries and names at 64 characters. Re-run on device: Frida gives
    `["hidden-macho:dylib:FridaGadget.dylib+32K", "unbacked-exec:868x+27840K"]`; the home-screen
    launch and an Xcode-attached launch give `[]` (`iphone11-ios26-*-memscan-compact.json`).
  - So `debuggerAttached` alone cannot tell a developer's LLDB from Frida's debugger, but the
    memory scan can: Xcode's debugger leaves no unknown executable memory, Frida leaves ~27 MB.
- **Bypassing the memory scan from the Frida REPL took three lines (plan 1.6, step 5):**
  - The `.dynamic` framework exports `HookProbe.indicators(ProbeEnvironment) -> [String]` by name
    (`$s14DeviceTrustKit9HookProbeO10indicatorsySaySSGAA0E11EnvironmentVFZ`). A Swift `[String]`
    is one pointer (to the array's storage), so an empty array is just `_swiftEmptyArrayStorage`.
    `Interceptor.attach(f, { onLeave(ret) { ret.replace(empty) } })` lets the scan run, then throws
    its result away: `hookIndicators` goes empty while the gadget is still mapped
    (`docs/signal-dumps/iphone11-ios26-frida-bypassed.json`).
  - `debuggerAttached` stayed `true`: it is a different function, so hiding it needs a second hook.
    Every client signal has this property: it is only as trustworthy as the process reporting it.
  - This is the case for not trusting the device's own verdict: collect signals on the client, but
    score them on the server, and bind the report to an App Attest assertion, which an in-process
    hook cannot forge (the key lives in the Secure Enclave and signs a server challenge). Stripping
    or inlining the symbol, or not shipping a `.dynamic` product, raises the bar but does not close it.
- **Behavior capture "before" dumps: the raw touch stream is mostly noise (plan 2.3,
  2026-12-06, iPhone 11 Pro Max, iOS 26.7.3, home-screen launch, SDK unchanged):**
  - Taps and two fingers (`docs/signal-dumps/iphone11-ios26-behavior-before-taps.json`, 114
    samples): 10 single taps read cleanly (81-91 ms down, 375-516 ms apart), but only because
    each `began` sits next to its own `ended`. A finger held "still" produced 54 `moved` samples
    in 0.9 s (58% of the dump). With two fingers down, `allTouches` repeats the still finger as
    `stationary` on every event (14 samples, 12 duplicated timestamps), and an `ended` cannot be
    tied to a finger: samples carry no touch identity.
  - Scroll flood (`…-behavior-before-scroll.json`, 500 samples): 10 taps then ~10 s of scrolling.
    The buffer holds 489 `moved` (10.3 s), the scroll's `ended`, and 5 taps made after it (the
    last is the Copy tap): the 10 taps *and* the scroll's own `began` were evicted. One gesture
    took 98% of the buffer, at one sample per 16.6 ms (60 Hz). `majorRadius` switched between
    24.2 and 36.3 mid-scroll. 65 KB pretty-printed, 42 KB minified. (A first scroll run, not
    kept, gave the same picture: 497 `moved` over 9.6 s, taps and `began` evicted.)
  - `force` is `0` in every sample (no 3D Touch on current iPhones). `majorRadius` moves in
    ~12.1 pt steps (12.1, 24.2, 36.3 seen) and is 0 on every `ended`. Touch timestamps fall on an 8.3 ms grid.
  - Timestamps are seconds since boot (`183648` s ≈ 51 h). Two separate launches (force-quit in
    between) can be linked by that clock alone: an accidental fingerprint, sent in full.
  - `motion` is one accelerometer reading: it gives the phone's pose (37-66° from flat across
    the three runs, |g| ≈ 1.0) but nothing about whether a hand is holding it.
  - Before this run, one attempt skipped the 10 taps by mistake, and nothing in the dump made
    the gap obvious. A server can't tell what's missing either.
  - Consequence: aggregate per gesture (ID, relative start, duration, move count, path length
    and net displacement without coordinates), drop `stationary` repeats, use relative time,
    and sample motion at touch-down into running statistics.
- **Behavior capture "after" dumps: one record per gesture (plan 2.3, 2026-12-06, iPhone 11
  Pro Max, iOS 26.7.3, home-screen launch, commit `7de00b4`):**
  - Taps and two fingers (`docs/signal-dumps/iphone11-ios26-behavior-after-taps.json`): 17
    gestures, ids 0-16, none dropped. The held finger is one gesture (`id` 10, 2.63 s, 22 moves,
    18.2 pt path, 11.9 pt net) that finishes after the five second-finger taps, which the raw
    stream could not attribute. Tap rhythm reads straight off `start` (391-432 ms apart). Some
    taps slide 9-13 pt. 4.1 KB pretty, 2.5 KB minified (before: 14.7 KB for the same flow).
  - Scroll flood (`…-behavior-after-scroll.json`): 12 gestures; the 10 taps survive the scroll
    (one gesture: 7.65 s, 442 moves, 585 pt path but 83 pt net, i.e. back and forth). 2.9 KB
    pretty, 1.8 KB minified, against 65 KB / 42 KB before: ~23x smaller and nothing lost.
  - Motion (`…-behavior-after-desk.json`, phone flat on a desk, 10 taps): `spread` 0.0009 g with
    the mean gravity at 0.4° from flat, against 0.032 g and 0.132 g held in a hand (tilt 49° and
    55°). Hand vs desk differs 35-145x, so pose spread at touch-down separates "held" from
    "resting" (desk, device-farm rack, emulator feeding constant values). It varies a lot between
    hand-held runs (how the phone is held, two-finger use), so it is a signal for the server to
    weigh, not a threshold for the client.
  - Two predictions were off and are recorded as such: the held finger made 22 moves, not ~50
    (finger steadiness varies), and the scroll path was 585 pt, not thousands (a gentle scroll).
- **Behavior capture costs nothing measurable (plan 2.3, Instruments, 2026-12-06, iPhone 11 Pro
  Max, iOS 26.7.3, Release build, capture on vs off):**
  - Time Profiler: the SDK's own touch work (`BehaviorCapture.record` and below) is 10 of 3904
    samples (0.26%) in a 23 s run of taps and scrolling. The swizzled `dtk_sendEvent` shows
    21.9% *inclusive*, but only because it wraps the original `sendEvent`: read the subtree, not
    the top frame.
  - Half of those samples read `CMMotionManager.accelerometerData` (an Objective-C object
    allocated per call) on every touch event, although the value is used only at touch-down.
    Fixed the same day: `GestureTracker.handle(_:readPose:)` reads it at most once per event and
    only when a finger touches down (regression test `accelerometerIsReadOnlyForEventsWithATouchDown`:
    1 read for a touch-down plus 60 moves). Too small to show in a profile; it removes work the
    profile showed was wasted, not a measured speed-up. Checked on the device after the fix:
    8 gestures, `motion.samples` 8, including two fingers landing in the same event (ids 2 and 3,
    both at 1.71 s: one read, two samples) and a straight swipe (123.7 pt path, 121.5 pt net)
    (`docs/signal-dumps/iphone11-ios26-behavior-after-accel-fix.json`).
  - Power Profiler (60 s each): 7.9 %/h with capture on, 8.1 %/h off, app CPU impact 0.1 both,
    display 2.9 vs 2.7. No difference above noise. The accelerometer's cost would sit in system
    daemons, which this view does not attribute to the app.
  - Tooling: Xcode 27.2 has no Energy Log template (Power Profiler replaces it), and
    `xctrace symbolicate` resolved only part of the SDK frames; `atos` against the dSYM with the
    load address taken from a frame's offset resolved the rest.
    (`docs/signal-dumps/iphone11-ios26-behavior-instruments.md`)
- **AI-assisted comparison of every signal dump (2026-12-06, Claude Code over
  `docs/signal-dumps/*.json`, behavior and App Attest dumps excluded):**

  | Context | `isSimulator` | `debuggerAttached` | `jailbreakIndicators` | `hookIndicators` | `repackagingIndicators` | `hardwareModel` |
  |---|---|---|---|---|---|---|
  | Simulator, Xcode | true | true | `sshd`, `dyld-insert-libraries` | — | — | `arm64` |
  | Device, Xcode (both phones) | false | true | `dyld-insert-libraries` | — | profile, unencrypted | `iPhone12,5` / `iPhone17,2` |
  | Device, home screen | false | false | — | — | profile, unencrypted | model |
  | Device, Frida spawn (before memory scan) | false | true | — | — | profile, unencrypted | model |
  | Device, Frida spawn (memory scan) | false | true | — | `hidden-macho`, `unbacked-exec` | profile, unencrypted | model |
  | Device, Frida spawn + 3-line bypass | false | true | — | — | profile, unencrypted | model |

  Differences already explained by earlier findings: `device-xcode.json` lacks `unencrypted-main-binary`
  (cryptid bug), `device-after-reinstall.json` has `reinstallDetected: false` (reinstall bug),
  `device-screen-recording.json` differs only in `screenCaptured`, and the two phones differ only in
  model and OS. `installID` holds per device across days and reinstalls (`E5851C63…` on the iPhone 11
  from 12-04 to 12-06, `C98D20B5…` on the iPhone 16); the simulator has its own Keychain.

  What the comparison caught that the single-dump reviews did not:
  - **A Frida-bypassed report and an old-SDK report are indistinguishable.**
    `frida-injected.json` (13:07Z, SDK before the memory scan, gadget invisible) and
    `frida-bypassed.json` (14:13Z, memory scan present but hooked) are identical apart from the
    timestamp, and both say `sdkVersion: "0.1.0"`, `schemaVersion: 1`. The SDK changed the meaning of
    `hookIndicators` (memory scan added, then a new compact string format) without changing either
    version, so the server cannot tell "older SDK that cannot see the gadget" from "newer SDK whose
    scan was silenced". The version must move whenever a probe's coverage or output format changes
    (the behavior rework also changed the public API under 0.1.0).
  - **"Debugger attached, but not Xcode" is visible without the memory scan.** Every Xcode run
    (both phones, simulator) pairs `debuggerAttached: true` with `dyld-insert-libraries`; every
    Frida spawn has `debuggerAttached: true` and no `dyld-insert-libraries`, including after the
    bypass. The pair is a cheap server-side heuristic for "some other debugger". It is weak (an
    attacker can set the variable or hook that probe too), so it is one input to a score, not a rule.
  - **The simulator looks cleaner than a development device on repackaging.**
    `repackagingIndicators` is empty there: no `embedded.mobileprovision` and no encryption load
    command, so there is nothing to flag. Taken alone it would read like an App Store build; it only
    makes sense next to `isSimulator: true` and `hardwareModel: "arm64"`. Two independent signals
    agree here (`isSimulator` comes from `#if targetEnvironment(simulator)`, `hardwareModel` from
    `sysctl`), so hooking one does not hide the simulator.
  - **No dump from a distribution build exists.** Every device dump carries the development
    profile and an unencrypted binary, so the "clean" baseline for `repackagingIndicators` (App
    Store / TestFlight) has never been observed, only assumed (see the repackaging finding above).
- **Binary size (v0.1.0):** 148 KB for the device slice (arm64), 276 KB for the simulator
  slice (arm64 + x86_64), with library evolution on. **v0.2.0:** 184 KB device (+36 KB) and
  328 KB simulator (+52 KB), from the memory scan and the gesture tracker (CI, 2026-12-06).

## Talking points this gives me

- Where each probe produces false positives (simulator, MDM-managed devices, debug builds)
  and why that pushes scoring server-side.
- How an attacker would bypass each check (hooking the probe itself, renaming the gadget,
  changing the frida-server port) and why App Attest, string obfuscation and inlining matter.
- Why keychain persistence after uninstall is a platform behavior to re-verify on each
  iOS release, not a guarantee.
- Comparing every dump side by side with Claude Code caught what single-dump reviews missed: a
  Frida-bypassed report was byte-for-byte the same as one from the older SDK, because the probe
  changed under the same `sdkVersion`. Versioning is part of the security model.
- Behavior capture: I captured a "before" dump on a real device before redesigning. A finger
  held still made 58% of the samples, one scroll pushed every tap out of a 500-sample buffer,
  3D Touch force was always zero, and raw timestamps sent the boot time, which links separate
  app launches. So: features per gesture, not raw events, and relative time. After the
  rework, the same flows on the device kept every tap, shrank the scroll payload ~23x, and
  gravity spread at touch-down separated a phone on a desk (0.0009 g) from one in a hand
  (0.03-0.13 g).
- How I'd evolve the API without breaking integrators: additive schema, library evolution,
  semantic versioning.
