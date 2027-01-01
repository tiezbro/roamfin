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
    let edges:[RouteMap.Edge]
    @Environment(\.accessibilityReduceMotion) private var systemReduce
    @Environment(\.scenePhase) private var phase
    @AppStorage("reduceMotion") private var still=false
    var body:some View {
        let staticOnly=FinPlayback.reduced(system:systemReduce,app:still) || phase != .active || edges.allSatisfy{$0.kind == .unknown}
        TimelineView(.animation(minimumInterval:1.0/18,paused:staticOnly)){ tick in
            Canvas { c,size in
                let step=tick.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy:2.25)
                for edge in edges {
                    let a=edge.from.location(size),b=edge.to.location(size)
                    var path=Path()
                    path.move(to:a)
                    let x=(a.x+b.x)*0.5
                    if edge.from == .link && edge.to == .internet {
                        path.addCurve(to:b,control1:CGPoint(x:b.x-40,y:a.y),control2:CGPoint(x:b.x-45,y:a.y))
                    }else{
                        path.addCurve(to:b,control1:CGPoint(x:x,y:a.y),control2:CGPoint(x:x,y:b.y))
                    }
                    let active=edge.kind != .unknown
                    let color:Color=edge.kind == .tunnel ? .orange : edge.kind == .local ? .mint:.secondary
                    c.stroke(path,with:.color(color.opacity(active ? 0.7:0.4)),
                             style:StrokeStyle(lineWidth:1.6,dash:active ? []:[4,5]))
                    if active && !staticOnly{
                        c.stroke(path,with:.color(color),style:StrokeStyle(lineWidth:2.6,lineCap:.round,dash:[5,31],dashPhase:-step*16))
                    }
                }
            }
        }.accessibilityHidden(true).allowsHitTesting(false)
    }
}

struct TopologyView:View {
    typealias Point=RouteMap.Point
    @EnvironmentObject var s:Store
    @State private var selected:Point = .base
    @AppStorage("baseNetworkName") var alias=""
    private var r:Reading{s.last}
    private var map:RouteMap {RouteMap(r,profile:s.evidenceProfile,bound:s.evidenceBound)}
    private struct Info {
        let title, state, detail:String
        let tone:Color
        init(_ label:String,_ value:String,_ body:String,_ evidence:RouteMap.PathKind){
            title=label;state=value;detail=body
            tone=evidence == .unknown ? .secondary:.green
        }
    }
    private func info(_ item:Point)->Info {
        switch item {
        case .mac:
            return Info("这台 Mac",r.here,"当前网卡  ·  "+r.device+"    Tailscale IP  ·  "+r.tsIP,map.physical)
        case .link:
            return Info(r.isOffice ? "本地网络":"当前网络",r.device,
                        "物理网关  ·  "+r.gateway+"    网络识别  ·  "+r.link,map.physical)
        case .china:
            let label=map.domestic == .local ? "本地直连":map.domestic == .tunnel ? "经出口":"未确认"
            if s.hasGeneric {
                let sample=s.genericProfile?.ruleSample ?? "未有有效签名样本"
                return Info("国内 IPv4",label,"签名样本 "+sample+" 经 "+r.branch+"；有效直连网段 "+r.total.formatted()+"，后台 "+(s.genericProfile?.runtimeState ?? "未激活")+"。",map.domestic)
            }
            return Info("国内 IPv4",label,"样本 180.101.49.44 经 "+r.branch+"。OpenClash 地址库 "+r.total.formatted()+" 条，托管路由 "+r.managed.formatted()+" 条。",map.domestic)
        case .base:
            let name=s.hasGeneric ? (s.genericProfile?.profileName ?? "Base Network") : !s.evidenceBound ? "未绑定" : alias.isEmpty ? (s.selectedNode?.name ?? s.evidenceProfile.exitIP):alias
            let peer=s.selectedNode
            let value=map.base == .local ? "局域网直连" : map.base == .tunnel ? peer?.path ?? "经隧道":peer?.online == true ? "在线 · 备用":peer == nil ? "未检测到":"节点离线"
            let note=map.base == .local ? "本地网关匹配。":map.base == .tunnel ? "Tailscale 路由已确认。":"未确认经该节点转发。"
            return Info("Base Network",value,name+"  ·  "+note+"OpenClash 运行状态需单独核实。",map.base)
        case .internet:
            let label=map.egress == .local ? "本地网关":map.egress == .tunnel ? "Exit Node":r.exitDisplay
            return Info("公网出口",label,"默认网卡  ·  "+r.internet+"    Exit Node  ·  "+r.exitDisplay+(r.exit.isEmpty ? "":"  ·  "+r.exitName),map.egress)
        case .lan:
            let label=map.subnet == .local ? "局域网直连":map.subnet == .tunnel ? "子网已接收":"未确认"
            let prefix=s.hasGeneric ? ((s.genericProfile?.profileLan ?? []).first ?? "未授权内网") : (!s.evidenceBound ? "未绑定":s.evidenceProfile.officeCIDR)
            return Info("内网访问",label,prefix+"  ·  "+r.subnet+"    代表网段的路径证据；服务连通性需另行测试。",map.subnet)
        }
    }
    private func node(_ item:Point,_ width:CGFloat)->some View{
        let value=info(item)
        let active=selected==item
        return Button{selected=item} label:{
            VStack(spacing:3) {
                Image(systemName:item.icon).font(.system(size:18)).frame(height:23)
                Text(value.title).font(.system(size:12.5,weight:.medium))
                Text(value.state).font(.system(size:11.5)).foregroundStyle(.secondary)
            }.lineLimit(1).minimumScaleFactor(0.8)
                .frame(width:min(120,width*0.205),height:72)
                .background(Color.pane,in:RoundedRectangle(cornerRadius:14))
                .shadow(color:.black.opacity(0.035),radius:4,y:2)
                .overlay(RoundedRectangle(cornerRadius:14).fill(active ? Color.orange.opacity(0.07) : .clear))
                .overlay(RoundedRectangle(cornerRadius:14).stroke(active ? Color.orange : .hair,lineWidth:active ? 1.3:0.7))
                .overlay(alignment:.topTrailing){ Circle().fill(value.tone).frame(width:6,height:6).padding(10) }
        }.buttonStyle(.plain).help(value.detail)
            .accessibilityLabel(value.title+"，"+value.state)
            .accessibilityAddTraits(active ? .isSelected:[])
    }
    private func legend(_ name:String,_ color:Color)->some View {
        HStack(spacing:5){
            Capsule().fill(color).frame(width:14,height:2)
            Text(name)
        }
    }
    var body:some View{
        let value=info(selected)
        VStack(alignment:.leading,spacing:10){
            HStack {
                Text("网络拓扑").font(.system(size:15,weight:.semibold)).accessibilityAddTraits(.isHeader)
                Spacer()
                if s.preview { Text("隔离预览 · 模拟数据").font(.callout).foregroundStyle(.secondary) }else if let date=r.stamp {
                    Text("更新于 "+date.formatted(date:.omitted,time:.standard)).monospacedDigit().font(.callout).foregroundStyle(.secondary)
                }
            }.padding(.horizontal,3)
            BoxGroup {
                GeometryReader { geo in
                    LinkArt(edges:map.links)
                    ForEach(Point.allCases,id:\.self){pt in
                        node(pt,geo.size.width).position(pt.location(geo.size))
                    }
                }.frame(height:196).background(Color.secondary.opacity(0.026))
                HStack(spacing:14){
                    legend("本地链路",.mint)
                    legend("Tailscale 隧道",.orange)
                    legend("未确认",.gray)
                    Spacer()
                    Text("点节点查看路径")
                }.foregroundStyle(.secondary).font(.system(size:11.5)).padding(.horizontal,17).padding(.vertical,8)
                Divider().opacity(0.65)
                HStack(spacing:14){
                    VStack(alignment:.leading,spacing:4){
                        Text(value.title+"  ·  "+value.state).fontWeight(.medium)
                        Text(value.detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
                    }
                    Spacer()
                    Button{ s.page=selected.page }label:{Label(selected.page.rawValue,systemImage:"chevron.forward").labelStyle(.titleAndIcon)}
                        .controlSize(.small).fixedSize()
                }.padding(.horizontal,16).padding(.vertical,12)
            }.clipShape(RoundedRectangle(cornerRadius:16))
            HStack(spacing:16){
                if s.hasGeneric{
                    StatusText(s.genericProfile?.agentFresh()==true ? "通用用户代理已观察到":"通用用户代理未确认",s.genericProfile?.agentFresh()==true ? .green:.orange)
                    StatusText(s.genericProfile?.workerFresh()==true ? "通用路由后台已观察到":"通用路由后台未确认",s.genericProfile?.workerFresh()==true ? .green:.orange)
                }else{
                    StatusText(r.running ? "自动切换服务运行中":"自动切换服务未运行",r.running ? .green:.orange)
                    StatusText(r.worker ? "路由服务运行中":"路由服务未运行",r.worker ? .green:.orange)
                }
                Spacer()
                Button("管理服务…"){s.page = .tests}.controlSize(.small)
            }.padding(.horizontal,4)
        }
    }
}
