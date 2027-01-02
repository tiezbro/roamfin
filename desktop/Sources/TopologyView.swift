import SwiftUI

private extension RouteMap.Point {
    var page:Page {
        switch self {
        case .mac: .tests
        case .link: .mode
        case .china: .rules
        case .base: .office
        case .internet: .tailscale
        case .lan: .lan
        }
    }
    var icon:String {
        switch self {
        case .mac: "laptopcomputer"
        case .link: "network"
        case .china: "globe.asia.australia"
        case .base: "house"
        case .internet: "arrow.up.right.circle"
        case .lan: "server.rack"
        }
    }
    func location(_ size:CGSize)->CGPoint{
        let pt:(CGFloat,CGFloat)
        switch self {
        case .mac:pt=(0.13,0.5)
        case .link:pt=(0.37,0.5)
        case .china:pt=(0.63,0.255)
        case .base:pt=(0.63,0.745)
        case .internet:pt=(0.87,0.255)
        case .lan:pt=(0.87,0.745)
        }
        return CGPoint(x:pt.0*size.width,y:pt.1*size.height)
    }
}

private struct LinkArt:View,Equatable {
    let map:RouteMap
    let selection:RouteMap.Point
    let failures:Set<RouteMap.Point>
    let visible:Bool
    // Numeric samples do not reconstruct the animated topology. Only
    // verified edge geometry, selection, faults or visibility can change it.
    static func ==(a:Self,b:Self)->Bool {
        a.map.links==b.map.links && a.selection==b.selection &&
        a.failures==b.failures && a.visible==b.visible
    }
    @Environment(\.accessibilityReduceMotion) private var systemReduce
    @AppStorage("reduceMotion") private var still=false
    var body:some View {
        let pathNodes=map.path(to:selection)
        let staticOnly=still || systemReduce || !visible || map.links.allSatisfy{$0.kind == .unknown || failures.contains($0.to)}
        TimelineView(.animation(minimumInterval:1.0/15,paused:staticOnly)){ tick in
            Canvas { c,size in
                let time=tick.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy:2.4)/2.4
                for edge in map.links {
                    let a=edge.from.location(size),b=edge.to.location(size)
                    var path=Path()
                    path.move(to:a)
                    let x=(a.x+b.x)*0.5
                    if edge.from == .link && edge.to == .internet {
                        path.addCurve(to:b,control1:CGPoint(x:b.x-40,y:a.y),control2:CGPoint(x:b.x-45,y:a.y))
                    }else{
                        path.addCurve(to:b,control1:CGPoint(x:x,y:a.y),control2:CGPoint(x:x,y:b.y))
                    }
                    let failed=failures.contains(edge.to)
                    let known=edge.kind != .unknown
                    let selected=pathNodes.contains(edge.from) && pathNodes.contains(edge.to)
                    let color:Color=failed ? .red:edge.kind == .tunnel ? .orange:edge.kind == .local ? .mint:.gray
                    let alpha=failed || selected ? 1.0:0.36
                    c.stroke(path,with:.linearGradient(Gradient(colors:[color.opacity(alpha*0.6),color.opacity(alpha)]),startPoint:a,endPoint:b),
                             style:StrokeStyle(lineWidth:selected ? 3:1.8,lineCap:.round,dash:known || failed ? []:[4,5]))
                    if known && !failed && !staticOnly {
                        for phase in [time,(time+0.5).truncatingRemainder(dividingBy:1)] {
                            let tail=path.trimmedPath(from:max(0,phase-0.13),to:phase)
                            c.stroke(tail,with:.color(color.opacity(alpha)),style:StrokeStyle(lineWidth:4,lineCap:.round))
                            if let tip=tail.currentPoint {
                                c.fill(Path(ellipseIn:CGRect(x:tip.x-2.5,y:tip.y-2.5,width:5,height:5)),with:.color(.white.opacity(alpha)))
                            }
                        }
                    }
                }
            }
        }.accessibilityHidden(true).allowsHitTesting(false)
    }
}

// Scene phase alone can stay active when a window is fully covered.
private struct OverviewVisibility:NSViewRepresentable {
    @Binding var visible:Bool
    final class Observer:NSView {
        var report:((Bool)->Void)?
        override func viewDidMoveToWindow(){
            super.viewDidMoveToWindow()
            NotificationCenter.default.removeObserver(self)
            if let window {
                NotificationCenter.default.addObserver(self,selector:#selector(update),name:NSWindow.didChangeOcclusionStateNotification,object:window)
            }
            update()
        }
        @objc private func update(){
            DispatchQueue.main.async { [weak self] in
                guard let self else{return}
                report?(window?.occlusionState.contains(.visible)==true)
            }
        }
    }
    func makeNSView(context:Context)->Observer {
        let view=Observer()
        view.report={visible=$0}
        return view
    }
    func updateNSView(_ nsView:Observer,context:Context){}
}

#if RENDER
extension EnvironmentValues {
    private enum FixtureKey:EnvironmentKey {static let defaultValue=[PathSample]()}
    var topologyFixture:[PathSample] {
        get {self[FixtureKey.self]}
        set {self[FixtureKey.self]=newValue}
    }
}
#endif

struct TopologyView:View {
    typealias Point=RouteMap.Point
    @EnvironmentObject var s:Store
    @Environment(\.scenePhase) private var phase
    @State private var selected:Point = .base
    #if RENDER
    @Environment(\.topologyFixture) private var samples
    #else
    @State private var samples=[PathSample]()
    #endif
    @State private var visible=false
    private var r:Reading{s.last}
    private var active:Bool {visible && phase == .active && s.page == .overview && !s.preview}
    private var plan:ProbePlan? {
        #if RENDER
        return ProbePlan(r,epoch:s.measurementEpoch)
        #else
        return active ? ProbePlan(r,epoch:s.measurementEpoch):nil
        #endif
    }
    private func title(_ point:Point)->String {
        switch point {
        case .mac:"这台 Mac"
        case .link:"当前网络"
        case .china:"国内公网"
        case .base:"Base Network"
        case .internet:"国外公网"
        case .lan:"内网访问"
        }
    }
    private func timing(_ point:Point,_ sample:PathSample?,now:Date)->String? {
        guard point != .mac && point != .link else{return nil}
        if (point == .china && r.routeFaults.contains(.domestic)) ||
            (point == .internet && r.routeFaults.contains(.foreign)) {return "正在复核"}
        if let sample {return sample.label}
        if let plan,let target=plan.target(point) {
            if !target.isRouter,let sample=samples.first(where:{$0.target==target && $0.fresh(plan,at:now)}),
               let branch=sample.branch,branch != (point == .china ? .domestic:.foreign) {return "目标走其他路径"}
            return "等待采样"
        }
        return ProbePlan.reason(for:point,in:r)
    }
    private func targetName(_ point:Point)->String {
        switch point {
        case .mac:return r.tsIP
        case .link:return r.gateway
        case .china,.internet:
            let branch:Reading.PublicBranch=point == .china ? .domestic:.foreign
            let targets=Set(r.conflicts.keys.filter{$0.branch==branch}.map(\.target))
            if targets.isEmpty {return point == .china ? "Baidu":"Google"}
            return [targets.contains(.baidu) ? "Baidu":nil,targets.contains(.google) ? "Google":nil]
                .compactMap{$0}.joined(separator:" / ")
        case .base:return r.genericProfile?.trustedRouter ?? ""
        case .lan:
            if let cidr=r.genericProfile?.routerLan,r.isOffice || r.receivedLAN.contains(cidr) {return cidr}
            return r.receivedLAN.first ?? ""
        }
    }
    private func node(_ item:Point,_ width:CGFloat,_ map:RouteMap,_ sample:PathSample?,now:Date)->some View{
        let selectedHere=selected==item
        let failed=sample?.failed==true
        let label=map.status(item,in:r)
        let latency=timing(item,sample,now:now)
        return Button{selected=item} label:{
            VStack(spacing:3) {
                Image(systemName:item.icon).font(.system(size:17)).frame(height:21)
                Text(title(item)).font(.system(size:12.5,weight:.medium))
                Text(label).font(.system(size:11.5)).foregroundStyle(.secondary)
                if let latency {
                    Text(latency).font(.system(size:11)).monospacedDigit().foregroundStyle(failed ? Color.red:.secondary)
                }
            }.lineLimit(1).minimumScaleFactor(0.8)
                .frame(width:min(118,width*0.205),height:latency==nil ? 72:82)
                .background(Color.pane,in:RoundedRectangle(cornerRadius:14))
                .shadow(color:.black.opacity(0.04),radius:4,y:2)
                .overlay(RoundedRectangle(cornerRadius:14).fill(selectedHere ? Color.accentColor.opacity(0.07) : .clear))
                .overlay(RoundedRectangle(cornerRadius:14).stroke(failed ? Color.red:selectedHere ? .accentColor:.hair,lineWidth:selectedHere ? 1.3:0.7))
        }.buttonStyle(.plain).help([targetName(item),label,sample.map{$0.transport == .tcp ? "TCP 连接耗时":$0.target.isRouter ? "ICMP RTT":"HTTPS"},latency].compactMap{$0}.filter{!$0.isEmpty}.joined(separator:" · "))
            .accessibilityLabel([title(item),label,latency].compactMap{$0}.joined(separator:"，"))
            .accessibilityAddTraits(selectedHere ? .isSelected:[])
    }
    private func legend(_ name:String,_ color:Color)->some View {
        HStack(spacing:5){Capsule().fill(color).frame(width:14,height:2);Text(name)}
    }
    private func detail(_ map:RouteMap,_ sample:PathSample?,now:Date)->some View {
        let failed=sample?.failed==true
        let nodes=map.path(to:selected)
        let path=nodes.first == .mac ? nodes.map(title).joined(separator:" → "):"路径待确认"
        return HStack(spacing:12){
            Image(systemName:selected.icon).font(.title2).frame(width:40,height:40)
                .background(.quaternary,in:RoundedRectangle(cornerRadius:12))
            VStack(alignment:.leading,spacing:5){
                HStack{
                    Text(title(selected)).fontWeight(.semibold)
                    if !targetName(selected).isEmpty {Text(targetName(selected)).foregroundStyle(.secondary)}
                    Text(map.status(selected,in:r)).foregroundStyle(.secondary)
                }
                Text(path).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
                if selected == .lan && !r.lanDetail.isEmpty {
                    Text(r.lanDetail).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
                }
            }
            Spacer(minLength:0)
            VStack(alignment:.trailing,spacing:5){
                if let latency=timing(selected,sample,now:now) {
                    Text(latency).monospacedDigit().fontWeight(.medium).foregroundStyle(failed ? Color.red:.primary)
                }
                Button(selected.page.rawValue+" ›"){s.page=selected.page}.buttonStyle(.link).font(.callout)
            }
        }.padding(.horizontal,16).padding(.vertical,12)
    }
    private func content(_ now:Date)->some View {
        let map=RouteMap(r,profile:s.evidenceProfile,bound:s.evidenceBound,now:now)
        var byPoint=[Point:PathSample]()
        if let plan {
            for point in Point.allCases {
                byPoint[point]=map.sample(for:point,from:samples,plan:plan,now:now)
            }
        }
        var failures=Set(r.routeFaults.map{$0 == .domestic ? Point.china:.internet})
        if r.lanConflict || map.lanFailure != nil {failures.insert(.lan)}
        return BoxGroup("网络拓扑"){
            GeometryReader { geo in
                LinkArt(map:map,selection:selected,failures:failures,visible:active).equatable()
                ForEach(Point.allCases,id:\.self){pt in
                    node(pt,geo.size.width,map,byPoint[pt],now:now).position(pt.location(geo.size))
                }
            }.frame(height:184).background(Color.secondary.opacity(0.026))
            HStack(spacing:14){
                legend("本地",.mint)
                legend("隧道",.orange)
                legend("失败",.red)
                legend("未确认",.gray)
                Spacer()
                Text("动画仅表示路径方向")
            }.foregroundStyle(.secondary).font(.system(size:11.5)).padding(.horizontal,17).padding(.vertical,8)
            Divider().opacity(0.65)
            detail(map,byPoint[selected],now:now)
        }
    }
    var body:some View {
        // Animation ticks may predate the last network observation or probe.
        // Use the current evidence clock for health and path validity; the tick
        // only requests a redraw. Actual expiry/fault rules remain unchanged.
        TimelineView(.animation(minimumInterval:1,paused:!active)){_ in content(Reading.evidenceTime)}
            .background(OverviewVisibility(visible:$visible))
            .onDisappear{
                visible=false
                #if !RENDER
                samples=[]
                #endif
            }
            #if !RENDER
            .task(id:plan?.scope){
                guard let key=plan?.scope,ProcessInfo.processInfo.environment["CI"]==nil else{return}
                let commands=ProbeCommands()
                let probe=PathProbe(run:{commands.run($0,$1,$2)},connectTCP:{GatewayTCPProbe.connect($0,$1,$2)})
                await withTaskCancellationHandler {
                    while !Task.isCancelled,let current=plan,current.scope==key {
                        let start=Date()
                        let values=await ProbeScheduler.shared.collect(current,using:probe,includeSkipped:true)
                        guard !Task.isCancelled,key==plan?.scope else{return}
                        s.recordRoutes(values)
                        if !values.isEmpty {
                            samples=values+samples.filter{old in old.fresh(current,at:Date()) && !values.contains{$0.target==old.target}}
                        }
                        do {try await Task.sleep(for:.seconds(values.isEmpty ? 1:max(1,ProbePlan.interval-Date().timeIntervalSince(start))))} catch{return}
                    }
                } onCancel: {commands.cancel()}
            }
            #endif
    }
}
