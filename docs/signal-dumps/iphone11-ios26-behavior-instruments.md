# Behavior capture cost: Instruments, 2026-12-06

Device: iPhone 11 Pro Max (xdmProMax11), iOS 26.7.3 (23H131). Xcode 27.2, Release build
(Product → Profile), SDK at commit `7de00b4`. "Off" = DemoApp's *Behavior capture* toggle off,
then force-quit and relaunch, so the `sendEvent` swizzle is never installed.

Traces (not in the repo, too large): `~/Desktop/dtk-traces/`. The `*-off.trace` files contain
two runs; run 1 duplicates the "on" recording (same PID), run 2 is the real "off" run.
Read with `xctrace show`; SDK frames resolved with `atos` against
`Release-iphoneos/DeviceTrustKit.framework.dSYM` (UUID `207C8FAB-4430-30A0-9963-E97CD2210B14`),
because `xctrace symbolicate` resolved only part of them.

## Time Profiler (1 ms sampling; flow: 10 taps, ~10 s scroll)

| | On (PID 2650) | Off (PID 2655) |
|---|---|---|
| Run length | 23.3 s | 23.1 s |
| DemoApp samples | 3904 | 4615 |
| DemoApp avg CPU | 17.5% | 20.7% |
| `dtk_sendEvent`, inclusive | 855 (21.9%) | absent |
| `BehaviorCapture.record`, inclusive (the SDK's own touch work) | **10 (0.26%)** | absent |
| `collectSignals` at launch (probes, not behavior) | 16 (0.4%) | 13 |

- `dtk_sendEvent` inclusive is an attribution artifact: the swizzled method calls the original
  `sendEvent`, so all of UIKit/SwiftUI touch handling sits under it. The SDK's own work is the
  `record` subtree.
- Of the 10 `record` samples, 5 are under `CMMotionManager.accelerometerData` (with
  `objc_alloc` / malloc): it is read on every touch event, but the value is used only at
  touch-down. The other 5 are `GestureTracker.handle` (dictionary lookup, `hypot`) and refcounting.

## Power Profiler (60 s; flow: ~20 s taps, ~20 s scroll, ~20 s taps; brightness 69% both)

| | On (PID 2661) | Off (PID 2667) |
|---|---|---|
| Run length | 60.8 s | 60.5 s |
| System power usage | 7.9 %/h | 8.1 %/h |
| DemoApp CPU impact | 0.1 | 0.1 |
| DemoApp GPU impact | 0.1 | 0.2 |
| DemoApp display impact | 2.9 | 2.7 |
| DemoApp avg CPU | 13.4% | 13.1% |

No difference above run-to-run noise ("off" is higher on system power). The display dominates.
Limitation: the accelerometer's own cost would sit in system daemons, which this summary does
not attribute to the app; one run each.
