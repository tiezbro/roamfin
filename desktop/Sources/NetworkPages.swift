import SwiftUI

// The cable.connector glyph depicts a plug. Draw the socket face and eight contacts.
private struct EthernetPort:Shape {
    func path(in rect:CGRect)->Path {
        var p=Path(roundedRect:CGRect(x:1,y:2,width:26,height:22),cornerRadius:4)
        p.addLines([CGPoint(x:5,y:7),CGPoint(x:23,y:7),CGPoint(x:23,y:17),
                    CGPoint(x:18,y:17),CGPoint(x:18,y:20),CGPoint(x:10,y:20),
                    CGPoint(x:10,y:17),CGPoint(x:5,y:17)])
        p.closeSubpath()
        var face=p.strokedPath(.init(lineWidth:1.65,lineJoin:.round))
        for pin in 0..<8 {
            face.addRect(CGRect(x:CGFloat(7+2*pin),y:7.8,width:1,height:3.5))
        }
        return face.applying(.init(scaleX:rect.width/28,y:rect.height/26))
    }
}

// Keep the centre of each small coastal scene clear for the native symbol
// and both labels. The illustration has no hover or network state of its own.
private struct ModeArtwork:View {
    @Environment(\.colorScheme) private var scheme
    let mode:NetMode
    let selected:Bool
    let localScene:ModePresentation.LocalScene

    var body:some View {
        let dark=scheme == .dark
        let sky=dark ? Color(red:0.23,green:0.19,blue:0.16):Color(red:1,green:0.988,blue:0.95)
        let horizon=dark ? Color(red:0.39,green:0.22,blue:0.12):Color(red:1,green:0.864,blue:0.70)
        let warm=dark ? Color(red:1,green:0.61,blue:0.24):Color(red:0.96,green:0.41,blue:0.06)
        let orange = !selected && (mode == .direct || mode == .full) ? Color(red:0.67,green:0.59,blue:0.52):warm
        let teal=dark ? Color(red:0.34,green:0.84,blue:0.79):Color(red:0.08,green:0.62,blue:0.61)
        Canvas { context,size in
            context.scaleBy(x:size.width/204,y:size.height/132)
            let frame=Path(CGRect(x:0,y:0,width:204,height:132))
            let base=selected ? sky:Color(white:dark ? 0.135:0.925)
            context.fill(frame,with:.linearGradient(Gradient(colors:[base,base,selected ? horizon:base]),
                startPoint:.zero,endPoint:CGPoint(x:60,y:142)))
            context.opacity=selected ? 1:0.54
            let rim=Color.white.opacity(dark ? 0.46:0.8)
            func line(_ path:Path,_ color:Color,_ width:CGFloat=1) {
                context.stroke(path,with:.color(color),style:StrokeStyle(lineWidth:width,lineCap:.round,lineJoin:.round))
            }
            func dot(_ x:CGFloat,_ y:CGFloat,_ radius:CGFloat,_ color:Color) {
                context.fill(Path(ellipseIn:CGRect(x:x-radius,y:y-radius,width:radius*2,height:radius*2)),with:.color(color))
            }
            func coast(_ h:CGFloat,_ rise:CGFloat,_ color:Color) {
                var p=Path()
                p.move(to:CGPoint(x:-2,y:h))
                p.addCurve(to:CGPoint(x:206,y:h-rise),control1:CGPoint(x:69,y:h-19),control2:CGPoint(x:118,y:h+72))
                p.addLine(to:CGPoint(x:206,y:142))
                p.addLine(to:CGPoint(x:-2,y:142))
                p.closeSubpath()
                context.fill(p,with:.color(color))
                line(p,rim,0.8)
            }
            func city(_ x:CGFloat,_ y:CGFloat) {
                var bluff=Path()
                bluff.move(to:CGPoint(x:131,y:128))
                bluff.addCurve(to:CGPoint(x:205,y:y-5),control1:CGPoint(x:156,y:y-17),control2:CGPoint(x:165,y:y+5))
                bluff.addLine(to:CGPoint(x:205,y:132))
                bluff.closeSubpath()
                context.fill(bluff,with:.color(orange.opacity(0.15)))
                for (index,height) in [CGFloat(10),21,15,27,12].enumerated() {
                    let left=x+CGFloat(index)*8
                    let block=CGRect(x:left,y:y-height,width:7,height:height)
                    context.fill(Path(roundedRect:block,cornerRadius:1.3),with:.color(orange.opacity(index%2==0 ? 0.43:0.7)))
                    for row in stride(from:4,to:Int(height)-1,by:4) {
                        let window=CGRect(x:left+2,y:y-height+CGFloat(row),width:3,height:1.3)
                        context.fill(Path(window),with:.color(rim))
                    }
                }
            }
            func building(_ x:CGFloat,_ y:CGFloat) {
                let block=CGRect(x:x-11,y:y-32,width:22,height:32)
                context.fill(Path(roundedRect:block,cornerRadius:2.5),with:.color(orange.opacity(0.76)))
                for row in 0..<4 {
                    for column in 0..<3 {
                        let pane=CGRect(x:x-7+CGFloat(column)*5.5,y:y-28+CGFloat(row)*5,width:3,height:2.6)
                        context.fill(Path(pane),with:.color(rim))
                    }
                }
                context.fill(Path(CGRect(x:x-3,y:y-7,width:6,height:7)),with:.color(rim))
            }
            func cottage(_ y:CGFloat,_ color:Color,at x:CGFloat=26) {
                var house=Path()
                house.addLines([CGPoint(x:x-13,y:y),CGPoint(x:x-13,y:y-15),CGPoint(x:x,y:y-26),
                                CGPoint(x:x+13,y:y-15),CGPoint(x:x+13,y:y)])
                house.closeSubpath()
                context.fill(house,with:.color(color.opacity(0.55)))
                var roof=Path()
                roof.addLines([CGPoint(x:x-16,y:y-14),CGPoint(x:x,y:y-28),CGPoint(x:x+16,y:y-14)])
                line(roof,color,2.8)
                context.fill(Path(CGRect(x:x-3,y:y-11,width:6,height:11)),with:.color(rim))
            }

            switch mode {
            case .direct:
                dot(180,76,15,orange.opacity(0.28))
                switch localScene {
                case .house:cottage(103,orange)
                case .building:building(26,103)
                case .unknown:break
                }
                coast(104,10,orange.opacity(0.25))
                coast(114,10,orange.opacity(0.40))
                coast(124,7,orange.opacity(0.55))
            case .split,.auto:
                cottage(75,teal)
                city(157,80)
                // Two currents start together, then peel away to either shore.
                for i in 0...5 {
                    let d=CGFloat(i)*3
                    var near=Path(),far=Path()
                    let fork=CGPoint(x:47+d*0.6,y:115+d*0.32)
                    near.move(to:CGPoint(x:8+d,y:139))
                    near.addQuadCurve(to:fork,control:CGPoint(x:47+d*0.6,y:134))
                    near.addCurve(to:CGPoint(x:-8,y:79-d),control1:CGPoint(x:54+d,y:99-d),control2:CGPoint(x:44+d,y:78-d))
                    far.move(to:fork)
                    far.addCurve(to:CGPoint(x:210,y:70+d),control1:CGPoint(x:68+d,y:108+d),control2:CGPoint(x:155,y:145+d))

                    let opacity=i==2 ? 0.88:0.22
                    line(near,teal.opacity(opacity),i==2 ? 2.8:1.5)
                    line(far,orange.opacity(opacity),i==2 ? 2.8:1.5)
                }
            case .full:
                // Two public destinations at the roaming site share one path to Base.
                coast(115,14,orange.opacity(0.16))
                coast(126,10,orange.opacity(0.26))
                building(21,79)
                cottage(88,orange,at:178)
                let join=CGPoint(x:85,y:119)
                for (symbol,y) in [("globe.asia.australia",CGFloat(88)),("globe.americas",CGFloat(111))] {
                    var route=Path()
                    route.move(to:CGPoint(x:21,y:79))
                    route.addQuadCurve(to:CGPoint(x:32,y:y),control:CGPoint(x:18,y:y))
                    route.move(to:CGPoint(x:49,y:y))
                    route.addCurve(to:join,control1:CGPoint(x:57,y:y),control2:CGPoint(x:60,y:119))
                    line(route,orange.opacity(0.84),2)
                    var globe=context.resolve(Image(systemName:symbol))
                    globe.shading = .color(orange)
                    context.draw(globe,in:CGRect(x:33,y:y-7.5,width:15,height:15))
                }
                var exit=Path()
                exit.move(to:join)
                exit.addCurve(to:CGPoint(x:178,y:94),control1:CGPoint(x:144,y:119),control2:CGPoint(x:178,y:123))
                exit.addLines([CGPoint(x:172,y:100),CGPoint(x:178,y:93),CGPoint(x:184,y:100)])
                line(exit,orange,3)
                dot(join.x,join.y,3.3,orange)
            }
        }
        .saturation(selected ? 1:0.24)
        .accessibilityHidden(true)
    }
}

struct ModePage:View {
    #if RENDER
    var registerHover:((NetMode,@escaping (Bool)->Void)->Void)?
    #endif
    @Environment(\.colorScheme) private var scheme
    @EnvironmentObject private var s:Store
    @State private var hover:NetMode?
    @FocusState private var focus:NetMode?
    private var model:ModePresentation {ModePresentation(reading:s.last,hover:hover)}
    private func choose(_ mode:NetMode) {
        hover=nil
        s.chooseMode(mode)
    }
    private func card(_ mode:NetMode)->some View {
        let onHover:(Bool)->Void={hover=model.hoverAfter(mode,inside:$0)}
        let state=model.state(mode,focus:focus)
        let selected=state == .active
        let highlight=Color.blue.opacity(scheme == .dark ? 0.58:0.42)
        let shape=RoundedRectangle(cornerRadius:16,style:.continuous)
        let accent=scheme == .dark ? Color(red:1,green:0.68,blue:0.34):Color(red:0.64,green:0.255,blue:0.025)
        return Button {choose(mode)} label:{
            VStack(spacing:9){
                Group {
                    switch mode {
                    case .direct:EthernetPort().frame(width:28,height:26)
                    case .full:Image(systemName:"arrow.triangle.merge")
                    case .split:Image(systemName:"arrow.triangle.branch")
                    case .auto:Image(systemName:"arrow.triangle.2.circlepath")
                    }
                }.font(.system(size:25,weight:.medium)).frame(height:30).accessibilityHidden(true)
                Text(mode.title).font(.system(size:15,weight:.semibold))
                Text(selected ? "已生效":mode == .split ? model.splitCaption:mode == .full ? "持续使用":model.directCaption)
                    .font(.callout).foregroundStyle(selected ? accent:Color.primary.opacity(0.68))
            }.frame(maxWidth:.infinity,minHeight:123)
             .background{ModeArtwork(mode:mode,selected:selected,localScene:model.localScene).clipShape(shape)
                 .shadow(color:.orange.opacity(selected ? 0.18:0),radius:6,y:2)}
             .overlay(shape.strokeBorder(selected ? Color.orange:state == .highlighted ? highlight:.hair,
                                         lineWidth:selected ? 1.6:state == .highlighted ? 1:0.8))
             .overlay(alignment:.topTrailing){
                 if selected {Image(systemName:"checkmark.circle.fill").foregroundStyle(accent).padding(12)}
             }.contentShape(Rectangle())
        }.buttonStyle(.plain).focusable().focused($focus,equals:mode).focusEffectDisabled()
         .onKeyPress(keys:[.return,.space],phases:.down){_ in choose(mode);return .handled}
         .onHover(perform:onHover)
         #if RENDER
         .onAppear{registerHover?(mode,onHover)}
         #endif
         .accessibilityIdentifier("mode."+mode.rawValue).accessibilityAddTraits(selected ? .isSelected:[])
         .disabled(s.busy)
    }
    var body:some View {
        Detail {
            VStack(spacing:14) {
                HStack {
                    StatusText(s.last.locationSummary,s.last.good ? .green:.secondary)
                    Spacer()
                    Text(model.policy).font(.callout.weight(.medium)).foregroundStyle(.secondary)
                }.padding(.horizontal,3)
                HStack(spacing:12){ForEach(ModePresentation.cards){card($0)}}
                Hint(model.guidance).frame(maxWidth:.infinity,alignment:.leading)
            }
            BoxGroup(model.heading) {
                ForEach(model.rows,id:\.title){row in
                    if row.title != "国内公网" {Line()}
                    HStack(spacing:12) {
                        Glyph(row.symbol)
                        Text(row.title).fontWeight(.medium).frame(width:65,alignment:.leading)
                        Group {
                            if let help=model.splitHelp,row.title=="国内公网" || row.title=="国外公网" {
                                Text(row.detail).help(help).accessibilityHint(help)
                            }else{Text(row.detail)}
                        }.foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
                        Spacer(minLength:0)
                    }.padding(.horizontal,16).padding(.vertical,8).frame(minHeight:55)
                }
            }
        }.onDisappear{hover=nil}
    }
}
struct OfficePage:View {
    @EnvironmentObject var s:Store
    var body:some View{
        Detail{
            GenericTrustEntrance()
            BoxGroup("当前网络"){
                Item("当前环境",s.genericProfile?.locationReason != nil ? (s.genericProfile?.locationDetail ?? "") : (s.last.isOffice ? "物理网关地址和 MAC 均匹配":"根据当前物理网关识别"),"location.fill",.blue){
                    StatusText(s.last.link,s.last.isOffice ? .green:.blue)
                }
                Line()
                Item("网卡地址",s.last.device,"network",.teal){Tail(s.last.here)}
                Line()
                Item("物理网关",s.last.mac.isEmpty ? "正在获取硬件地址":s.last.mac,"wifi.router.fill",.indigo){Tail(s.last.gateway)}
            }
            if s.hasGeneric {
                BoxGroup("通用 Base Network"){
                    Item(s.genericProfile?.profileName ?? "Base Network",s.last.link,"network"){Tail(s.genericProfile?.profileRole ?? "—")}
                    Line()
                    Item("规则服务与出口","实际节点可见性需核对"){Tail(s.evidenceProfile.exitIP)}
                    Line()
                    Item("授权内网"){Tail((s.genericProfile?.profileLan ?? []).isEmpty ? "无" : (s.genericProfile?.profileLan ?? []).joined(separator:", "))}
                }
                if s.genericProfile?.administrator == true {GenericManagementAliases()}
            } else if !s.readOnly {
            BoxGroup("网络识别",foot:"这里只设置这台 Mac 的识别条件。请确保旁路由已经发布对应的子网。"){
                Item("本地网关",s.settings.officeMAC,"building.2.fill",.blue){ Tail(s.settings.officeGateway) }
                Line()
                Item("内网网段","","circle.grid.3x3.fill",.teal){ Tail(s.settings.officeCIDR) }
                Line()
                Item("Tailscale 出口",s.settings.exitIP,"point.3.connected.trianglepath.dotted",.indigo){Tail(s.selectedNode?.name ?? "当前不可见")}
                Line()
                Item("网关路径",s.selectedNode?.path ?? "等待节点信息","arrow.triangle.branch",.green){
                    Button("编辑识别条件…"){s.sheet = .network}.disabled(!s.last.isCurrent)
                }
            }
            Hint("旧版站点仅保留现有网络。需要通用配置时使用创建或加入 Base Network。")
            }
            Integration()
        }
    }
}
struct RulesPage:View {
    @EnvironmentObject var s:Store
    var body:some View {
        Detail{
            GenericRulesSync()
            if s.genericProfile?.profileStatus != "profile-saved" {
            BoxGroup("国内地址库",foot:"复用远端 OpenClash 的 IPv4 网段，并排除需要代理的地址。直连规则仅作用于 IPv4。"){
                Item("国内 IPv4 网段","\(s.last.managed) 条由本程序管理的路由","list.bullet.rectangle",.indigo){
                    Button("\(s.last.total.formatted()) 条 · 浏览…"){s.sheet = .ruleList}.disabled(s.last.rules.isEmpty)
                }
                Line()
                Item("地址库同步",s.last.listDate.map{"上次更新  ·  "+$0.formatted(date:.abbreviated,time:.shortened)} ?? "本机没有地址库","arrow.triangle.2.circlepath",.blue){
                    Button("立即同步"){s.sync()}.disabled(s.readOnly || !s.last.isOffice || s.busy || !s.last.exit.isEmpty || !["legacy","current"].contains(s.last.version))
                }
                Line()
                Item("自动同步",s.readOnly ? "未绑定" : s.settings.autoSync ? "返回 Base Network 时及在本地每 \(s.settings.syncHours) 小时更新":"手动更新","clock.fill",.orange){
                    Button("编辑…"){s.sheet = .rules}.disabled(!s.last.isCurrent)
                }
            }
            BoxGroup("始终经远端出口访问",foot:"例外从本地直连清单中排除。只在智能分流生效时使用，更新路由可能需要 90 秒。"){
                if s.settings.viaOffice.isEmpty {
                    Item("没有自定义例外","可添加一个 IPv4 地址或网段。","arrow.turn.up.right",.teal){
                        Button("添加例外…"){s.sheet = .rules}.disabled(!s.last.isCurrent)
                    }
                }else{
                    ForEach(s.settings.viaOffice.prefix(6),id:\.self){prefix in
                        Item(prefix,"","point.topleft.down.to.point.bottomright.curvepath",.teal){Tail("远端出口")}
                        Line()
                    }
                    Item("共 \(s.settings.viaOffice.count) 条"){Button("管理…"){s.sheet = .rules}.disabled(!s.last.isCurrent)}
                }
            }
            Integration()
            }
        }
    }
}
struct LANPage:View {
    @EnvironmentObject var s:Store
    @State var selection:Resource?
    var body:some View{
        Detail{
            if s.hasGeneric {
              BoxGroup("签名授权内网",foot:"只展示本机已核验配置中的范围。单个代表路径不等于服务权限或连通性。"){
                  if (s.genericProfile?.profileLan ?? []).isEmpty{Item("没有授权内网","仅共享出口不包含任何子网"){Tail("无")}}
                  else{ForEach(s.genericProfile?.profileLan ?? [],id:\.self){cidr in Item(cidr,"签名授权范围"){Tail(s.last.lanStatus(cidr))};Line()}}
              }
            } else if s.readOnly { Integration() } else {
            BoxGroup("内网网段",foot:"Tailscale 的子网接收开关会影响所有已批准的子网。端口测试仅验证 TCP 连接，不验证登录权限。"){
                Item(s.settings.officeCIDR,s.last.isOffice ? "在 Base Network 内优先使用本地网络":"当前网卡  ·  \(s.last.subnet)","externaldrive.connected.to.line.below.fill",.teal){
                    Tail(s.selectedNode?.offers.contains(s.settings.officeCIDR)==true ? "已发布":"未检测到")
                }
                Line()
                Item("异地接收子网路由","不改变本地网关上的授权范围","point.3.connected.trianglepath.dotted",.blue){
                    Toggle("启用子网",isOn:Binding(get:{s.settings.lanEnabled},set:{v in var c=s.settings;c.lanEnabled=v;s.save(c)})).labelsHidden().toggleStyle(.switch).disabled(!s.last.isCurrent || s.busy)
                }
            }
            }
            BoxGroup(s.hasGeneric ? "常用服务（书签不代表权限）":"常用服务") {
                ForEach(s.lan){entry in
                    if entry.id != s.lan.first?.id{Line()}
                    Item(entry.label,entry.url,entry.icon,.blue){
                        if let o=s.lanResults[entry.id]{StatusText(o.value,o.good ? .green:.orange)}
                        Button { if let u=entry.address{NSWorkspace.shared.open(u)} }label:{ Image(systemName:"arrow.up.forward.app").font(.title3) }
                            .buttonStyle(.borderless).help("打开 \(entry.label)").disabled(entry.address==nil)
                        Menu{
                            Button("测试端口"){s.scan([entry])}.disabled(s.scanning)
                            Button("编辑…"){s.sheet = .entry(entry)}
                            Button("移除",role:.destructive){
                                s.confirm("移除「\(entry.label)」？","此操作只会移除本机的快捷入口。",action:"移除",danger:true){s.commitEntries(s.lan.filter{$0.id != entry.id})}
                            }
                        }label:{ Image(systemName:"ellipsis.circle") }.menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().help("更多操作")
                    }
                }
                if !s.lan.isEmpty{Line(inset:16)}
                HStack {
                    Button{ s.sheet = .entry(Resource(label:"",url:"http://")) }label:{Label("添加服务",systemImage:"plus")}.disabled(s.lan.count>=24)
                    Spacer()
                    if s.scanning{ProgressView().controlSize(.small)}
                    Button("测试全部端口"){s.scan(s.lan)}.disabled(s.scanning || s.lan.isEmpty)
                }.padding(.horizontal,16).padding(.vertical,12)
            }
            Integration()
        }
    }
}

struct EditSheet:View{
    @EnvironmentObject var s:Store
    @Environment(\.dismiss) var close
    let kind:Sheet
    @State var config:Profile
    @State var entry:Resource
    @State var lines:String
    @State var issue:String?
    @State var checking=false
    @State var query=""
    init(_ which:Sheet,profile:Profile){
        kind=which;_config=State(initialValue:profile)
        if case .entry(let r)=which{_entry=State(initialValue:r)}else{_entry=State(initialValue:Resource(label:"",url:""))}
        _lines=State(initialValue:profile.viaOffice.joined(separator:"\n"))
    }
    var title:String{switch kind{case .network:"Base Network";case .rules:"分流规则";case .entry:"服务入口";case .ruleList:"国内 IPv4 地址库"}}
    var body:some View{
        VStack(spacing:0){
            HStack{Text(title).font(.title2.bold());Spacer();if checking {ProgressView().controlSize(.small)}}.padding(22)
            Divider()
            if case .ruleList=kind {
                TextField("筛选网段",text:$query).textFieldStyle(.roundedBorder).padding()
                List(s.last.rules.filter{query.isEmpty || $0.contains(query)},id:\.self){Text($0).monospaced().textSelection(.enabled)}.frame(height:330)
            }else{
                Form{fields}.formStyle(.grouped).frame(height:height)
            }
            if let issue{Text(issue).foregroundStyle(.red).fixedSize(horizontal:false,vertical:true).padding(.horizontal).padding(.bottom,10)}
            Divider()
            HStack{
                if case .ruleList=kind{
                    Text("\(s.last.total.formatted()) 条前缀").foregroundStyle(.secondary);Spacer()
                    Button("完成"){close()}.keyboardShortcut(.defaultAction)
                }else{
                    Spacer();Button("取消"){close()}.keyboardShortcut(.cancelAction)
                    Button("保存"){commit()}.keyboardShortcut(.defaultAction).disabled(checking)
                }
            }.padding(18)
        }.frame(width:510)
    }
    var height:CGFloat{switch kind{case .entry:178;case .network:385;default:358}}
    @ViewBuilder var fields:some View{
        switch kind {
        case .network:
            Section("识别条件"){
                TextField("网关 IPv4",text:$config.officeGateway)
                TextField("网关 MAC 地址",text:$config.officeMAC)
                TextField("子网 CIDR",text:$config.officeCIDR)
            }
            Section{
                Picker("出口节点",selection:$config.exitID){
                    if !s.last.nodes.contains(where:{$0.id==config.exitID}){Text("原节点 · \(config.exitIP)").tag(config.exitID)}
                    ForEach(s.last.nodes.filter{$0.isExit || $0.id==config.exitID}){ node in Text("\(node.name) · \(node.ip)").tag(node.id) }
                }.onChange(of:config.exitID){_,id in if let n=s.last.nodes.first(where:{$0.id==id}){config.exitIP=n.ip}}
                Text("仅显示本机可见的出口。更换节点前，请确认目标提供所需子网和 DNS。原有管理员组件仍按出厂时的本地网关识别本地环境。").font(.callout).foregroundStyle(.secondary)
            }
        case .rules:
            Section{
                Toggle("自动同步",isOn:$config.autoSync)
                Stepper("同步间隔　\(config.syncHours) 小时",value:$config.syncHours,in:1...168).disabled(!config.autoSync)
            }
            Section("始终经远端出口访问"){
                TextEditor(text:$lines).font(.system(.body,design:.monospaced)).frame(height:96)
                Text("每行一个公开 IPv4 或 CIDR，例如 1.1.8.1 或 1.1.8.0/24。移除一行即可删除例外。").font(.callout).foregroundStyle(.secondary)
            }
        case .entry:
            TextField("名称",text:$entry.label)
            TextField("地址",text:$entry.url)
            Text("使用 HTTP 或 HTTPS 地址。请勿填写账号、密码或带令牌的链接。").foregroundStyle(.secondary)
        case .ruleList: EmptyView()
        }
    }
    func commit(){
        if case .entry=kind{
            entry.label=entry.label.trimmingCharacters(in:.whitespacesAndNewlines)
            guard !entry.label.isEmpty,entry.address != nil,entry.label.count<=40 else{issue="请填写有效的名称及网页地址。";return}
            var list=s.lan
            if let i=list.firstIndex(where:{$0.id==entry.id}){list[i]=entry}else{list.append(entry)}
            s.lanResults.removeValue(forKey:entry.id)
            s.commitEntries(list);return
        }
        config.viaOffice=lines.split(separator:"\n").map{$0.trimmingCharacters(in:.whitespacesAndNewlines)}.filter{!$0.isEmpty}
        let value=config
        checking=true
        Task {
            do{
                let validated=try await Task.detached{try Local.validated(value)}.value
                checking=false;close()
                s.save(validated)
            }catch{issue=error.localizedDescription;checking=false}
        }
    }
}
