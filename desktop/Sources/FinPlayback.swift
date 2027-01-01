import Foundation

// Hover, keyboard activation and clicks all share the same single playback.
struct FinPlayback {
    static let milliseconds = 1390
    static let duration = Double(milliseconds) / 1000
    private(set) var start:Date?

    static func reduced(system:Bool, app:Bool) -> Bool {system || app}

    mutating func play(reduced:Bool, at date:Date = Date()) {
        guard !reduced, start == nil else{return}
        start = date
    }
    func elapsed(at date:Date, reduced:Bool) -> TimeInterval {
        guard !reduced, let start else{return 0}
        let elapsed = date.timeIntervalSince(start)
        return (0..<Self.duration).contains(elapsed) ? elapsed:0
    }
    mutating func stop() {start = nil}
    mutating func finish(_ stamp:Date) {
        if stamp == start {stop()}
    }
}
