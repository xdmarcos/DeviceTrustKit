import CoreMotion
import ObjectiveC
import UIKit

/// One touch event. Deliberately no coordinates or view content: timing, pressure and
/// contact size are enough for behavior biometrics and keep the data privacy-safe.
public struct TouchSample: Codable, Sendable, Equatable {
    public let timestamp: TimeInterval
    public let phase: Int
    public let force: Double
    public let majorRadius: Double
}

public struct MotionSample: Codable, Sendable, Equatable {
    public let timestamp: TimeInterval
    public let x: Double
    public let y: Double
    public let z: Double
}

public struct BehaviorSnapshot: Codable, Sendable, Equatable {
    public let touches: [TouchSample]
    public let motion: MotionSample?
}

@MainActor
final class BehaviorCapture {
    static let shared = BehaviorCapture()

    private let capacity = 500
    private(set) var touches: [TouchSample] = []
    private let motionManager = CMMotionManager()
    private var hookInstalled = false

    func start() {
        installTouchHookOnce()
        // Pull-based and low frequency: no handler closure waking the CPU at 100 Hz.
        if motionManager.isAccelerometerAvailable, !motionManager.isAccelerometerActive {
            motionManager.accelerometerUpdateInterval = 0.1
            motionManager.startAccelerometerUpdates()
        }
    }

    func stop() {
        motionManager.stopAccelerometerUpdates()
    }

    func snapshot() -> BehaviorSnapshot {
        let motion = motionManager.accelerometerData.map {
            MotionSample(timestamp: $0.timestamp, x: $0.acceleration.x, y: $0.acceleration.y, z: $0.acceleration.z)
        }
        return BehaviorSnapshot(touches: touches, motion: motion)
    }

    func record(_ touchSet: Set<UITouch>) {
        for touch in touchSet {
            touches.append(TouchSample(
                timestamp: touch.timestamp,
                phase: touch.phase.rawValue,
                force: Double(touch.force),
                majorRadius: Double(touch.majorRadius)
            ))
        }
        if touches.count > capacity { touches.removeFirst(touches.count - capacity) }
    }

    /// Swizzles `UIWindow.sendEvent(_:)` so every touch in the host app passes through us
    /// without the host app changing any code.
    private func installTouchHookOnce() {
        guard !hookInstalled else { return }
        hookInstalled = true
        guard let original = class_getInstanceMethod(UIWindow.self, #selector(UIWindow.sendEvent(_:))),
              let swizzled = class_getInstanceMethod(UIWindow.self, #selector(UIWindow.dtk_sendEvent(_:)))
        else { return }
        method_exchangeImplementations(original, swizzled)
    }
}

extension UIWindow {
    @objc fileprivate func dtk_sendEvent(_ event: UIEvent) {
        if event.type == .touches, let touches = event.allTouches {
            BehaviorCapture.shared.record(touches)
        }
        dtk_sendEvent(event) // implementations are exchanged: this calls the original sendEvent
    }
}

@MainActor
enum ScreenCaptureProbe {
    /// Screen recording, mirroring or AirPlay: a remote-access / screen-sharing signal.
    static func isCaptured() -> Bool {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .contains { scene in
                if #available(iOS 17.0, *) {
                    return scene.traitCollection.sceneCaptureState == .active
                } else {
                    return scene.screen.isCaptured
                }
            }
    }
}
