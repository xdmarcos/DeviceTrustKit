# Changelog

`DeviceTrust.sdkVersion` is sent with every report. Bump it whenever a probe's coverage or
output format changes, not only the public API: the server reads an empty `hookIndicators`
differently depending on what the reporting SDK could see. A test checks that the newest
entry here matches `sdkVersion`.

## 0.2.0 (2026-12-06)

- **Hook probe:** live memory scan for executable code not backed by a loaded image
  (`hidden-macho:` and `unbacked-exec:` indicators). It catches a Frida gadget injected by
  Frida's debugger, which the dyld-image and port checks miss.
- **Hook probe output:** compact, address-free indicator strings
  (`hidden-macho:dylib:<name>+<size>K`, one `unbacked-exec:<count>x+<size>K` summary).
- **Behavior capture (breaking):** `BehaviorSnapshot.touches` is replaced by `gestures`
  (one `GestureSample` per finger), `droppedGestures` and a `MotionSummary` sampled at
  touch-down. New `DeviceTrust.drainBehaviorSnapshot()`. No boot-relative timestamps.
- Schema stays at 1: `DeviceSignals` fields are unchanged.

## 0.1.0 (2026-12-04)

- First release: jailbreak, hook (dyld images, frida-server port), debugger, simulator,
  repackaging and screen-capture probes; reinstall-resistant install ID; App Attest;
  per-touch behavior samples.
