import CoreMotion
import Foundation
import ObjectiveC
import UIKit

/// One finished touch gesture: a finger from touch-down to lift-off. Aggregated on the device,
/// so there are no per-frame samples, no absolute coordinates and no boot-relative clock.
public struct GestureSample: Codable, Sendable, Equatable {
    /// Increasing counter for this capture session, in the order gestures began. Gaps tell the
    /// server that gestures were dropped or are still in progress.
    public let id: Int
    /// Seconds from capture start to touch-down.
    public let start: Double
    /// Seconds from touch-down to lift-off (or cancellation).
    public let duration: Double
    /// Movement events while the finger was down.
    public let moveCount: Int
    /// Distance travelled, in points.
    public let pathLength: Double
    /// Straight-line distance from touch-down to lift-off, in points: near 0 for a tap, close to
    /// `pathLength` for a straight swipe. Relative to the gesture's own start, never a screen position.
    public let netDisplacement: Double
    /// Largest contact radius, in points. iOS reports it in coarse steps (about 12 pt).
    public let maxRadius: Double
    /// Largest force. Always 0 on iPhones without 3D Touch, which is every current model.
    public let maxForce: Double
    /// The system cancelled the touch (a gesture recognizer, an incoming call) instead of the
    /// finger lifting.
    public let cancelled: Bool
}

/// Device pose at each touch-down, aggregated. A phone held in a hand changes pose between
/// touches; one on a desk or in a device-farm rack does not.
public struct MotionSummary: Codable, Sendable, Equatable {
    /// Touch-downs with an accelerometer reading.
    public let samples: Int
    /// Mean gravity vector at touch-down, in g.
    public let meanX: Double
    public let meanY: Double
    public let meanZ: Double
    /// Square root of the summed per-axis variance at touch-down, in g. Near 0 when the device
    /// does not move between touches.
    public let spread: Double
}

public struct BehaviorSnapshot: Codable, Sendable, Equatable {
    /// Finished gestures, oldest first.
    public let gestures: [GestureSample]
    /// Finished gestures dropped because the buffer was full: the list is incomplete when > 0.
    public let droppedGestures: Int
    public let motion: MotionSummary?
}

// MARK: - Pure core (tested without UIKit)

enum TouchPhase: Sendable {
    case began, moved, stationary, ended, cancelled
}

struct Vector3: Sendable, Equatable {
    var x: Double, y: Double, z: Double
}

/// One touch event as the tracker sees it. `finger` is the identity of the `UITouch` object,
/// which UIKit keeps for the whole life of a touch.
struct TouchEvent: Sendable {
    let finger: ObjectIdentifier
    let phase: TouchPhase
    /// Seconds on the system uptime clock (the clock of `UITouch.timestamp`).
    let timestamp: TimeInterval
    /// Position in window points. Used only for distances; never stored.
    let x: Double
    let y: Double
    let radius: Double
    let force: Double
}

/// Turns raw touch events into one `GestureSample` per finger. `stationary` events are
/// ignored: UIKit repeats a still finger in every event while another finger moves.
struct GestureTracker {
    let origin: TimeInterval
    let capacity: Int
    private(set) var finished: [GestureSample] = []
    private(set) var dropped = 0
    private var active: [ObjectIdentifier: Active] = [:]
    private var nextID = 0
    private var pose = PoseStats()

    private struct Active {
        let id: Int
        let start: TimeInterval
        let startX: Double, startY: Double
        var lastX: Double, lastY: Double
        var moves = 0
        var path = 0.0
        var maxRadius: Double
        var maxForce: Double
    }

    init(origin: TimeInterval, capacity: Int = 200) {
        self.origin = origin
        self.capacity = capacity
    }

    /// Handles one `UIEvent`'s touches. `readPose` is called at most once, and only when a finger
    /// touches down: reading the accelerometer allocates, and Instruments showed it on every
    /// event (60/s while scrolling) when it was read unconditionally.
    mutating func handle(_ events: [TouchEvent], readPose: () -> Vector3?) {
        let reading = events.contains { $0.phase == .began } ? readPose() : nil
        for e in events { handle(e, pose: reading) }
    }

    /// `pose` is the latest accelerometer reading; it is recorded only at touch-down.
    mutating func handle(_ e: TouchEvent, pose reading: Vector3? = nil) {
        switch e.phase {
        case .began:
            active[e.finger] = Active(
                id: nextID, start: e.timestamp, startX: e.x, startY: e.y, lastX: e.x, lastY: e.y,
                maxRadius: e.radius, maxForce: e.force
            )
            nextID += 1
            if let reading { pose.add(reading) }
        case .moved:
            guard var g = active[e.finger] else { return }
            g.moves += 1
            g.path += hypot(e.x - g.lastX, e.y - g.lastY)
            (g.lastX, g.lastY) = (e.x, e.y)
            g.maxRadius = max(g.maxRadius, e.radius)
            g.maxForce = max(g.maxForce, e.force)
            active[e.finger] = g
        case .stationary:
            return
        case .ended, .cancelled:
            // UIKit reports radius 0 on lift-off, so radius and force are not taken from here.
            guard let g = active.removeValue(forKey: e.finger) else { return }
            let path = g.path + hypot(e.x - g.lastX, e.y - g.lastY)
            finish(GestureSample(
                id: g.id,
                start: Self.ms(g.start - origin),
                duration: Self.ms(e.timestamp - g.start),
                moveCount: g.moves,
                pathLength: Self.tenth(path),
                netDisplacement: Self.tenth(hypot(e.x - g.startX, e.y - g.startY)),
                maxRadius: Self.tenth(g.maxRadius),
                maxForce: Self.tenth(g.maxForce),
                cancelled: e.phase == .cancelled
            ))
        }
    }

    var snapshot: BehaviorSnapshot {
        BehaviorSnapshot(gestures: finished, droppedGestures: dropped, motion: pose.summary)
    }

    /// Returns the snapshot and clears it. Gestures in progress stay, and ids keep counting.
    mutating func drain() -> BehaviorSnapshot {
        defer {
            finished = []
            dropped = 0
            pose = PoseStats()
        }
        return snapshot
    }

    private mutating func finish(_ sample: GestureSample) {
        finished.append(sample)
        if finished.count > capacity {
            finished.removeFirst(finished.count - capacity)
            dropped += 1
        }
    }

    private static func ms(_ seconds: Double) -> Double { (seconds * 1000).rounded() / 1000 }
    private static func tenth(_ value: Double) -> Double { (value * 10).rounded() / 10 }
}

/// Running mean and variance per axis (Welford), so no readings are kept.
struct PoseStats {
    private(set) var count = 0
    private var mean = Vector3(x: 0, y: 0, z: 0)
    private var m2 = Vector3(x: 0, y: 0, z: 0)

    mutating func add(_ v: Vector3) {
        count += 1
        let n = Double(count)
        let d = Vector3(x: v.x - mean.x, y: v.y - mean.y, z: v.z - mean.z)
        mean.x += d.x / n; mean.y += d.y / n; mean.z += d.z / n
        m2.x += d.x * (v.x - mean.x); m2.y += d.y * (v.y - mean.y); m2.z += d.z * (v.z - mean.z)
    }

    var summary: MotionSummary? {
        guard count > 0 else { return nil }
        let n = Double(count)
        let spread = ((m2.x + m2.y + m2.z) / n).squareRoot()
        func r(_ v: Double) -> Double { (v * 10_000).rounded() / 10_000 }
        return MotionSummary(samples: count, meanX: r(mean.x), meanY: r(mean.y), meanZ: r(mean.z), spread: r(spread))
    }
}

// MARK: - UIKit glue

@MainActor
final class BehaviorCapture {
    static let shared = BehaviorCapture()

    private var tracker: GestureTracker?
    private var capturing = false
    private let motionManager = CMMotionManager()
    private var hookInstalled = false

    func start() {
        installTouchHookOnce()
        if tracker == nil { tracker = GestureTracker(origin: ProcessInfo.processInfo.systemUptime) }
        capturing = true
        // Pull-based and low frequency: no handler closure waking the CPU at 100 Hz. The value is
        // read only at touch-down.
        if motionManager.isAccelerometerAvailable, !motionManager.isAccelerometerActive {
            motionManager.accelerometerUpdateInterval = 0.1
            motionManager.startAccelerometerUpdates()
        }
    }

    func stop() {
        capturing = false
        motionManager.stopAccelerometerUpdates()
    }

    func snapshot() -> BehaviorSnapshot {
        tracker?.snapshot ?? BehaviorSnapshot(gestures: [], droppedGestures: 0, motion: nil)
    }

    func drain() -> BehaviorSnapshot {
        tracker?.drain() ?? BehaviorSnapshot(gestures: [], droppedGestures: 0, motion: nil)
    }

    func record(_ touches: Set<UITouch>) {
        guard capturing, tracker != nil else { return }
        let events = touches.compactMap { touch -> TouchEvent? in
            guard let phase = TouchPhase(touch.phase) else { return nil }
            let point = touch.location(in: nil) // window coordinates
            return TouchEvent(
                finger: ObjectIdentifier(touch),
                phase: phase,
                timestamp: touch.timestamp,
                x: Double(point.x),
                y: Double(point.y),
                radius: Double(touch.majorRadius),
                force: Double(touch.force)
            )
        }
        tracker?.handle(events) {
            motionManager.accelerometerData.map {
                Vector3(x: $0.acceleration.x, y: $0.acceleration.y, z: $0.acceleration.z)
            }
        }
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

extension TouchPhase {
    init?(_ phase: UITouch.Phase) {
        switch phase {
        case .began: self = .began
        case .moved: self = .moved
        case .stationary: self = .stationary
        case .ended: self = .ended
        case .cancelled: self = .cancelled
        default: return nil // pointer region phases (iPad trackpad, Mac)
        }
    }
}

extension UIWindow {
    @objc fileprivate func dtk_sendEvent(_ event: UIEvent) {
        // Only this window's touches: with several windows, `allTouches` would count each twice.
        if event.type == .touches, let touches = event.touches(for: self) {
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
