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

private struct LinkArt:View {
    let map:RouteMap
    let selection:RouteMap.Point
    let failures:Set<RouteMap.Point>
    let visible:Bool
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
        return ProbePlan(r,epoch:s.networkEpoch)
        #else
        return active ? ProbePlan(r,epoch:s.networkEpoch):nil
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
    private func status(_ point:Point,_ map:RouteMap,_ sample:PathSample?)->String {
        switch point {
        case .mac:return r.here=="—" ? "地址待确认":r.here
        case .link:return r.device=="—" ? "接口待确认":r.device
        case .lan:
            if r.lanConflict {return "地址冲突"}
            if r.genericProfile?.profileRole=="shared-exit" {return "仅共享出口"}
            if sample?.milliseconds != nil {return "路由器可达"}
            if map.subnet == .tunnel {return "已接收子网路由"}
            if map.subnet == .local {return "Base 本地网络"}
            return r.genericProfile?.profileLan?.isEmpty == false ? "已授权 · 待确认":"内网未确认"
        case .base:
            return map.base == .local ? "本地网关":map.base == .tunnel ? "经隧道":"路径待确认"
        case .china,.internet:
            guard let edge=map.links.first(where:{$0.to==point}),edge.kind != .unknown else{return "路径待确认"}
            if edge.kind == .local {return point == .china && r.split ? "IPv4 本地直连":"本地直连"}
            return edge.from == .base ? "经 Base 出口":"经隧道"
        }
    }
    private func timing(_ point:Point,_ sample:PathSample?)->String? {
        guard point != .mac && point != .link else{return nil}
        if let sample {return sample.label}
        if plan?.target(point) != nil {return "等待采样"}
        return ProbePlan.reason(for:point,in:r)
    }
    private func targetName(_ point:Point)->String {
        switch point {
        case .mac:return r.tsIP
        case .link:return r.gateway
        case .china:return "Baidu"
        case .base:return r.genericProfile?.trustedRouter ?? ""
        case .lan:return r.genericProfile?.routerLan ?? r.receivedLAN.first ?? ""
        case .internet:return "Google"
        }
    }
    private func node(_ item:Point,_ width:CGFloat,_ map:RouteMap,_ sample:PathSample?)->some View{
        let selectedHere=selected==item
        let failed=sample?.failed==true
        let label=status(item,map,sample)
        let latency=timing(item,sample)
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
        }.buttonStyle(.plain).help([targetName(item),label,latency].compactMap{$0}.filter{!$0.isEmpty}.joined(separator:" · "))
            .accessibilityLabel([title(item),label,latency].compactMap{$0}.joined(separator:"，"))
            .accessibilityAddTraits(selectedHere ? .isSelected:[])
    }
    private func legend(_ name:String,_ color:Color)->some View {
        HStack(spacing:5){Capsule().fill(color).frame(width:14,height:2);Text(name)}
    }
    private func detail(_ map:RouteMap,_ sample:PathSample?)->some View {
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
                    Text(status(selected,map,sample)).foregroundStyle(.secondary)
                }
                Text(path).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
            }
            Spacer(minLength:0)
            VStack(alignment:.trailing,spacing:5){
                if let latency=timing(selected,sample) {
                    Text(latency).monospacedDigit().fontWeight(.medium).foregroundStyle(failed ? Color.red:.primary)
                }
                Button(selected.page.rawValue+" ›"){s.page=selected.page}.buttonStyle(.link).font(.callout)
            }
        }.padding(.horizontal,16).padding(.vertical,12)
    }
    private func content(_ now:Date)->some View {
        var byPoint=[Point:PathSample]()
        if let plan {
            for point in Point.allCases {
                byPoint[point]=samples.first{$0.target==plan.target(point) && $0.fresh(plan,at:now)}
            }
        }
        let map=RouteMap(r,profile:s.evidenceProfile,bound:s.evidenceBound,now:now,samples:byPoint)
        let failures=Set(byPoint.filter{$0.value.failed}.keys)
        return BoxGroup("网络拓扑"){
            GeometryReader { geo in
                LinkArt(map:map,selection:selected,failures:failures,visible:active)
                ForEach(Point.allCases,id:\.self){pt in
                    node(pt,geo.size.width,map,byPoint[pt]).position(pt.location(geo.size))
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
            detail(map,byPoint[selected])
        }
    }
    var body:some View {
        TimelineView(.animation(minimumInterval:1,paused:!active)){tick in content(tick.date)}
            .background(OverviewVisibility(visible:$visible))
            .onDisappear{
                visible=false
                #if !RENDER
                samples=[]
                #endif
            }
            #if !RENDER
            .task(id:plan){
                samples=[]
                guard let key=plan,ProcessInfo.processInfo.environment["CI"]==nil else{return}
                let commands=ProbeCommands()
                let probe=PathProbe(run:{commands.run($0,$1,$2)},onMismatch:{ observed in
                    Task { @MainActor in
                        if observed==plan {s.last.publicPathConflict=true}
                    }
                })
                await withTaskCancellationHandler {
                    while !Task.isCancelled && key==plan {
                        let start=Date()
                        let values=await ProbeScheduler.shared.collect(key,using:probe,includeSkipped:true)
                        guard !Task.isCancelled,key==plan else{return}
                        samples=values
                        do {try await Task.sleep(for:.seconds(max(1,17-Date().timeIntervalSince(start))))} catch{return}
                    }
                } onCancel: {commands.cancel()}
            }
            #endif
    }
}
