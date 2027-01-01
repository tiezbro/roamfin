import SwiftUI

/// The illustration is independent of network state. Its waves never represent throughput.
struct FinScene: View {
    @Environment(\.accessibilityReduceMotion) private var systemReduceMotion
    @Environment(\.colorScheme) private var scheme
    @AppStorage("reduceMotion") private var reduceMotion = false
    @State private var playback = FinPlayback()

    private var still: Bool { FinPlayback.reduced(system:systemReduceMotion, app:reduceMotion) }

    private func play() {
        playback.play(reduced:still)
    }

    var body: some View {
        Button(action: play) {
            TimelineView(.animation(minimumInterval: 1.0 / 60, paused: playback.start == nil || still)) { tick in
                let elapsed = playback.elapsed(at:tick.date, reduced:still)
                Canvas { context, size in
                    FinArt(dark: scheme == .dark).draw(context, size: size, time: elapsed)
                }
            }
            .mask(LinearGradient(stops: [.init(color: .clear, location: 0),
                                         .init(color: .black, location: 0.38)],
                                 startPoint: .leading, endPoint: .trailing))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("播放 Roamfin 鱼鳍动效")
        .accessibilityHidden(still)
        .disabled(still)
        .allowsHitTesting(!still)
        .onHover { inside in if inside { play() } }
        .onKeyPress(keys: [.return, .space], phases: .down) { _ in
            guard !still else { return .ignored }
            play()
            return .handled
        }
        .onAppear { play() }
        .onChange(of: still) { if still { playback.stop() } }
        .onDisappear { playback.stop() }
        .task(id: playback.start) {
            guard let stamp = playback.start else { return }
            try? await Task.sleep(for: .milliseconds(FinPlayback.milliseconds))
            if !Task.isCancelled { playback.finish(stamp) }
        }
    }
}

private struct FinArt {
    let dark: Bool

    // Keyframes use the prototype's 980 × 400 coordinate space.
    private typealias Pose = (t: Double, x: CGFloat, y: CGFloat, angle: Double)
    private static let fin: [Pose] = [
        (0,0,0,0), (0.17,14,79,6), (0.31,21,123,4), (0.54,-36,-20,-3),
        (0.74,-19,25,1), (0.88,-8,-6,-1), (1,0,0,0)
    ]
    private static let wake: [Pose] = [
        (0,0,0,0), (0.28,40,18,0), (0.54,-2,-20,-3), (0.78,-31,4,0), (1,0,0,0)
    ]
    private static let wave: [Pose] = [
        (0,0,0,0), (0.28,-22,-11,0), (0.60,-48,12,0), (0.80,-21,-5,0), (1,0,0,0)
    ]

    private func moving(_ base: GraphicsContext, _ frames: [Pose], _ t: Double,
                        pivot: CGPoint = .zero) -> GraphicsContext {
        guard t > 0, t < 1, let i = frames.firstIndex(where: { $0.t >= t }) else { return base }
        let a = frames[i-1], b = frames[i]
        let u = (t-a.t)/(b.t-a.t)
        let f = u*u*(3-2*u)
        var ctx = base
        ctx.translateBy(x: a.x+(b.x-a.x)*f+pivot.x, y: a.y+(b.y-a.y)*f+pivot.y)
        ctx.rotate(by: .degrees(a.angle+(b.angle-a.angle)*f))
        ctx.translateBy(x: -pivot.x, y: -pivot.y)
        return ctx
    }

    private func point(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: x, y: y) }

    func draw(_ context: GraphicsContext, size: CGSize, time: Double) {
        guard size.width > 0, size.height > 0 else { return }
        var ctx = context
        let scale = min(size.width/650, max(size.width/980, size.height/400))
        ctx.translateBy(x: size.width-980*scale, y: size.height/2-200*scale)
        ctx.scaleBy(x: scale, y: scale)
        let ivory = dark ? Color(white: 0.19) : Color(red: 1, green: 0.98, blue: 0.95)
        let sand = dark ? Color(white: 0.095) : Color(red: 0.965, green: 0.905, blue: 0.847)
        let rim = dark ? Color(white: 0.44) : Color(red: 1, green: 0.99, blue: 0.965)
        let shade = dark ? Color.black : Color(red: 0.65, green: 0.42, blue: 0.28)
        let paper = Gradient(colors: [ivory, sand])
        ctx.fill(Path(CGRect(x: -100, y: -150, width: 1200, height: 700)),
                 with: .linearGradient(paper, startPoint: .zero, endPoint: point(686,400)))
        var arcs = Path()
        arcs.move(to: point(830,236))
        arcs.addQuadCurve(to: point(1020,8), control: point(907,54))
        arcs.move(to: point(863,237))
        arcs.addQuadCurve(to: point(1015,98), control: point(922,138))
        arcs.move(to: point(905,228))
        arcs.addQuadCurve(to: point(1030,178), control: point(966,161))
        ctx.stroke(arcs, with: .color(rim), lineWidth: 2.5)

        func swell(_ path: Path, progress: Double, thickness: CGFloat = 2) {
            var layer = moving(ctx, Self.wave, progress)
            layer.addFilter(.shadow(color: shade.opacity(0.23), radius: 9*scale, y: -7*scale))
            layer.drawLayer { wave in
                wave.fill(path, with: .linearGradient(paper, startPoint: point(270,210), endPoint: point(425,430)))
                wave.stroke(path, with: .color(rim), lineWidth: thickness)
            }
        }
        var back = Path()
        back.move(to: point(-100,337))
        back.addCurve(to: point(498,282), control1: point(264,358), control2: point(276,232))
        back.addCurve(to: point(1090,220), control1: point(720,332), control2: point(821,151))
        back.addLine(to: point(1090,600))
        back.addLine(to: point(-100,600))
        back.closeSubpath()
        swell(back, progress: 1-time/1.1)

        var fin = moving(ctx, Self.fin, time/1.18, pivot: point(610,277))
        fin.addFilter(.shadow(color: shade.opacity(dark ? 0.65 : 0.45), radius: 10*scale,
                              x: 7*scale, y: 13*scale))
        fin.addFilter(.shadow(color: .black.opacity(0.24), radius: 2*scale, x: 2*scale, y: 3*scale))
        fin.drawLayer { layer in
            var blade = Path()
            blade.move(to: point(468,295))
            blade.addCurve(to: point(785,70), control1: point(558,150), control2: point(687,68))
            let highlight = blade
            blade.addCurve(to: point(791,290), control1: point(710,141), control2: point(683,287))
            blade.addCurve(to: point(468,295), control1: point(668,315), control2: point(624,188))
            blade.closeSubpath()
            let orange = Gradient(colors: [
                Color(red: 1, green: 0.68, blue: 0.26), Color(red: 1, green: 0.46, blue: 0.05),
                Color(red: 0.93, green: 0.32, blue: 0.01)
            ])
            layer.fill(blade.offsetBy(dx: 0, dy: 4), with: .color(Color(red: 0.73, green: 0.26, blue: 0)))
            layer.fill(blade, with: .linearGradient(orange, startPoint: point(510,70), endPoint: point(772,292)))
            layer.stroke(blade, with: .color(.orange), lineWidth: 1.3)
            layer.stroke(highlight, with: .color(Color(red: 1, green: 0.8, blue: 0.46)), lineWidth: 2.4)
        }
        var trail = Path()
        trail.move(to: point(517,295))
        trail.addCurve(to: point(759,303), control1: point(621,245), control2: point(652,322))
        trail.addCurve(to: point(517,295), control1: point(680,343), control2: point(593,270))
        let wake = moving(ctx, Self.wake, time/1.29, pivot: point(620,299))
        wake.fill(trail, with: .color(Color(red: 0.99, green: 0.42, blue: 0.04)))

        var mid = Path()
        mid.move(to: point(-100,417))
        mid.addCurve(to: point(390,294), control1: point(149,357), control2: point(214,262))
        mid.addCurve(to: point(650,307), control1: point(515,321), control2: point(522,257))
        mid.addCurve(to: point(1090,215), control1: point(816,376), control2: point(850,165))
        mid.addLine(to: point(1090,600))
        mid.addLine(to: point(-100,600))
        mid.closeSubpath()
        swell(mid, progress: time/1.18, thickness: 3)

        let t = time/FinPlayback.duration
        if t > 0.4 && t < 0.94 {
            var splash = ctx
            let u = (t-0.4)/0.54
            splash.opacity = min((t-0.4)/0.12, (0.94-t)/0.42)*0.7
            splash.translateBy(x: 603, y: 311)
            splash.scaleBy(x: 0.25+1.3*u, y: 0.55+0.51*u)
            var ripple = Path()
            ripple.move(to: point(-208,21))
            ripple.addQuadCurve(to: point(214,8), control: point(6,-89))
            splash.stroke(ripple, with: .color(rim), lineWidth: 5)
            var glint = Path()
            glint.move(to: point(-136,7))
            glint.addQuadCurve(to: point(132,18), control: point(22,-35))
            splash.stroke(glint, with: .color(.orange), lineWidth: 2.5)
        }

        var front = Path()
        front.move(to: point(-100,449))
        front.addCurve(to: point(619,322), control1: point(236,383), control2: point(328,201))
        front.addCurve(to: point(1090,299), control1: point(829,408), control2: point(857,312))
        front.addLine(to: point(1090,600))
        front.addLine(to: point(-100,600))
        front.closeSubpath()
        swell(front, progress: 1-(time-0.19)/1.16)
    }
}
