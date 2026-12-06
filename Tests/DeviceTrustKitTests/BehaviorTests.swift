import Foundation
import Testing
@testable import DeviceTrustKit

/// Stands in for a `UITouch`: the tracker only needs a stable identity per finger.
private final class Finger {}

private func touch(
    _ finger: Finger, _ phase: TouchPhase, at t: TimeInterval,
    x: Double = 100, y: Double = 100, radius: Double = 24.2, force: Double = 0
) -> TouchEvent {
    TouchEvent(finger: ObjectIdentifier(finger), phase: phase, timestamp: t, x: x, y: y, radius: radius, force: force)
}

/// Boot-relative clock as on the device dumps (~51 h since boot).
private let bootClock: TimeInterval = 183_640

@Suite("Behavior capture")
struct BehaviorCaptureTests {
    @Test func tapBecomesOneGestureWithTimeRelativeToCaptureStart() {
        var tracker = GestureTracker(origin: bootClock)
        let f = Finger()
        tracker.handle(touch(f, .began, at: bootClock + 8.227))
        tracker.handle(touch(f, .ended, at: bootClock + 8.309, radius: 0))

        let snap = tracker.snapshot
        #expect(snap.gestures == [GestureSample(
            id: 0, start: 8.227, duration: 0.082, moveCount: 0, pathLength: 0, netDisplacement: 0,
            maxRadius: 24.2, maxForce: 0, cancelled: false
        )])
        #expect(snap.droppedGestures == 0)
    }

    @Test func swipeAccumulatesPathAndNetDisplacement() {
        var tracker = GestureTracker(origin: 0)
        let f = Finger()
        tracker.handle(touch(f, .began, at: 1, x: 0, y: 0))
        tracker.handle(touch(f, .moved, at: 1.016, x: 3, y: 4, radius: 36.3))
        tracker.handle(touch(f, .moved, at: 1.033, x: 6, y: 8))
        tracker.handle(touch(f, .moved, at: 1.05, x: 6, y: 0))
        tracker.handle(touch(f, .ended, at: 1.06, x: 6, y: 0, radius: 0))

        let g = tracker.snapshot.gestures[0]
        #expect(g.moveCount == 3)
        #expect(g.pathLength == 18) // 5 + 5 + 8
        #expect(g.netDisplacement == 6)
        #expect(g.maxRadius == 36.3) // the radius 0 that UIKit reports on lift-off is ignored
    }

    @Test func twoFingersAreKeptApartAndStationaryRepeatsAreIgnored() {
        var tracker = GestureTracker(origin: 0)
        let held = Finger(), tapper = Finger()
        tracker.handle(touch(held, .began, at: 1))
        tracker.handle(touch(tapper, .began, at: 1.5))
        tracker.handle(touch(held, .stationary, at: 1))
        tracker.handle(touch(held, .stationary, at: 1))
        tracker.handle(touch(tapper, .ended, at: 1.58))
        tracker.handle(touch(held, .moved, at: 1.6, x: 101))
        tracker.handle(touch(held, .stationary, at: 1.6, x: 101))
        tracker.handle(touch(held, .ended, at: 2, x: 101))

        let gestures = tracker.snapshot.gestures
        #expect(gestures.map(\.id) == [1, 0]) // finished order; ids follow touch-down order
        #expect(gestures[0].duration == 0.08)
        #expect(gestures[1].moveCount == 1)
        #expect(gestures[1].duration == 1)
    }

    @Test func longScrollDoesNotEvictEarlierTaps() {
        var tracker = GestureTracker(origin: 0)
        for i in 0..<10 {
            let f = Finger()
            tracker.handle(touch(f, .began, at: Double(i)))
            tracker.handle(touch(f, .ended, at: Double(i) + 0.08))
        }
        let scroll = Finger()
        tracker.handle(touch(scroll, .began, at: 20, y: 0))
        for frame in 1...600 { // 10 s at 60 Hz: more events than the old 500-sample buffer
            tracker.handle(touch(scroll, .moved, at: 20 + Double(frame) / 60, y: Double(frame % 100)))
        }
        tracker.handle(touch(scroll, .ended, at: 30.01, y: 0))

        let snap = tracker.snapshot
        #expect(snap.gestures.count == 11)
        #expect(snap.gestures.last?.moveCount == 600)
        #expect(snap.droppedGestures == 0)
    }

    @Test func fullBufferDropsOldestAndCountsThem() {
        var tracker = GestureTracker(origin: 0, capacity: 3)
        for i in 0..<5 {
            let f = Finger()
            tracker.handle(touch(f, .began, at: Double(i)))
            tracker.handle(touch(f, .ended, at: Double(i) + 0.1))
        }
        let snap = tracker.snapshot
        #expect(snap.gestures.map(\.id) == [2, 3, 4])
        #expect(snap.droppedGestures == 2)
    }

    @Test func eventsWithoutTouchDownAreIgnored() {
        // A finger already down when capture started.
        var tracker = GestureTracker(origin: 0)
        let f = Finger()
        tracker.handle(touch(f, .moved, at: 1))
        tracker.handle(touch(f, .ended, at: 2))
        #expect(tracker.snapshot.gestures.isEmpty)
    }

    @Test func cancelledTouchIsFlagged() {
        var tracker = GestureTracker(origin: 0)
        let f = Finger()
        tracker.handle(touch(f, .began, at: 1))
        tracker.handle(touch(f, .cancelled, at: 1.2))
        #expect(tracker.snapshot.gestures.first?.cancelled == true)
    }

    @Test func poseIsSampledAtTouchDownOnly() throws {
        var tracker = GestureTracker(origin: 0)
        let f = Finger()
        let pose = Vector3(x: -0.1, y: -0.79, z: -0.63)
        tracker.handle(touch(f, .began, at: 1), pose: pose)
        tracker.handle(touch(f, .moved, at: 1.1), pose: Vector3(x: 1, y: 1, z: 1))
        tracker.handle(touch(f, .ended, at: 1.2), pose: Vector3(x: 1, y: 1, z: 1))

        let motion = try #require(tracker.snapshot.motion)
        #expect(motion == MotionSummary(samples: 1, meanX: -0.1, meanY: -0.79, meanZ: -0.63, spread: 0))
    }

    /// Regression (Instruments, 2026-12-06): the accelerometer was read on every touch event,
    /// half of the SDK's own samples while scrolling, though only touch-down uses it.
    @Test func accelerometerIsReadOnlyForEventsWithATouchDown() throws {
        var tracker = GestureTracker(origin: 0)
        var reads = 0
        let readPose = { () -> Vector3? in reads += 1; return Vector3(x: 0, y: -0.6, z: -0.8) }
        let scroll = Finger(), tap = Finger()

        tracker.handle([touch(scroll, .began, at: 1)], readPose: readPose)
        for frame in 1...60 {
            tracker.handle([touch(scroll, .moved, at: 1 + Double(frame) / 60, y: Double(frame))], readPose: readPose)
        }
        #expect(reads == 1) // one touch-down, 60 moves

        // A second finger lands while the first moves: one read for the whole event.
        tracker.handle([touch(scroll, .moved, at: 2.1, y: 61), touch(tap, .began, at: 2.1)], readPose: readPose)
        tracker.handle([touch(scroll, .ended, at: 2.2, y: 61), touch(tap, .ended, at: 2.2)], readPose: readPose)
        #expect(reads == 2)

        let motion = try #require(tracker.snapshot.motion)
        #expect(motion.samples == 2)
        #expect(tracker.snapshot.gestures.count == 2)
    }

    @Test func poseSpreadIsZeroOnADeskAndGrowsInAHand() {
        func spread(_ poses: [Vector3]) -> Double? {
            var tracker = GestureTracker(origin: 0)
            for (i, pose) in poses.enumerated() {
                let f = Finger()
                tracker.handle(touch(f, .began, at: Double(i)), pose: pose)
                tracker.handle(touch(f, .ended, at: Double(i) + 0.1))
            }
            return tracker.snapshot.motion?.spread
        }
        let desk = Array(repeating: Vector3(x: 0, y: 0, z: -1), count: 5)
        let hand = [Vector3(x: 0, y: -0.6, z: -0.8), Vector3(x: 0, y: -0.8, z: -0.6),
                    Vector3(x: 0, y: -0.6, z: -0.8), Vector3(x: 0, y: -0.8, z: -0.6)]
        #expect(spread(desk) == 0)
        #expect(spread(hand) == 0.1414) // sqrt(0.01 + 0.01)
        #expect(spread([]) == nil)
    }

    @Test func drainClearsTheSnapshotButKeepsCountingIDs() {
        var tracker = GestureTracker(origin: 0)
        let first = Finger(), held = Finger(), second = Finger()
        tracker.handle(touch(first, .began, at: 1), pose: Vector3(x: 0, y: 0, z: -1))
        tracker.handle(touch(first, .ended, at: 1.1))
        tracker.handle(touch(held, .began, at: 1.5))

        let drained = tracker.drain()
        #expect(drained.gestures.map(\.id) == [0])
        #expect(tracker.snapshot == BehaviorSnapshot(gestures: [], droppedGestures: 0, motion: nil))

        tracker.handle(touch(held, .ended, at: 2)) // in progress during the drain: kept
        tracker.handle(touch(second, .began, at: 3))
        tracker.handle(touch(second, .ended, at: 3.1))
        #expect(tracker.snapshot.gestures.map(\.id) == [1, 2])
    }

    @Test func snapshotRoundTripsThroughJSONWithoutBootClock() throws {
        var tracker = GestureTracker(origin: bootClock)
        let f = Finger()
        tracker.handle(touch(f, .began, at: bootClock + 2), pose: Vector3(x: 0, y: -0.6, z: -0.8))
        tracker.handle(touch(f, .ended, at: bootClock + 2.09))
        let snap = tracker.snapshot

        let data = try JSONEncoder().encode(snap)
        #expect(try JSONDecoder().decode(BehaviorSnapshot.self, from: data) == snap)
        #expect(!String(decoding: data, as: UTF8.self).contains("1836"))
    }
}
