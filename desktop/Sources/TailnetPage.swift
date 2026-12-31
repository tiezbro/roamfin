import SwiftUI
import AppKit
import ImageIO

private struct PingRecord {
    let value:TailPing
    let date:Date
    let ip:String
}

@MainActor private final class DeviceProbes:ObservableObject {
    @Published var results:[String:PingRecord]=[:]
    @Published var working=Set<String>()
    private var revision=UUID()
    func reset(){
        revision=UUID()
        results.removeAll()
        working.removeAll()
    }
    func check(_ target:TailDevice){
        #if !RENDER
        guard !target.isLocal, target.online, Tailnet.ipFamily(target.ip) != nil,
              working.insert(target.id).inserted else{return}
        let key=revision
        Task {
            let answer=await Task.detached(priority:.utility){
                let result=try? Local.call(Local.ts,["ping","--c=3","--timeout=2s",target.ip],timeout:9)
                return TailPing.read(result?.1 ?? "")
            }.value
            guard revision==key else{return}
            results[target.id]=PingRecord(value:answer,date:Date(),ip:target.ip)
            working.remove(target.id)
        }
        #endif
    }
    func recent(_ item:TailDevice) -> PingRecord? {
        guard let record=results[item.id],record.ip==item.ip,item.online,
              Date().timeIntervalSince(record.date)<120 else{return nil}
        return record
    }
}

// Do not persist the avatar URL or send credentials. Only the account's own
// allow-listed HTTPS host may serve the image. Never follow a redirect.
private final class PhotoPolicy: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session:URLSession,task:URLSessionTask,willPerformHTTPRedirection response:HTTPURLResponse,
                    newRequest request:URLRequest,completionHandler:@escaping (URLRequest?)->Void){
        completionHandler(nil)
    }
    static func download(_ url:URL) async throws -> Data? {
        guard Tailnet.photoURL(url.absoluteString) != nil else{return nil}
        let c=URLSessionConfiguration.ephemeral
        c.urlCache=nil
        c.httpCookieStorage=nil
        c.urlCredentialStorage=nil
        c.timeoutIntervalForResource=7
        c.timeoutIntervalForRequest=5
        let session=URLSession(configuration:c,delegate:PhotoPolicy(),delegateQueue:nil)
        defer{session.invalidateAndCancel()}
        let (bytes,response)=try await session.bytes(from:url)
        guard let http=response as? HTTPURLResponse, http.statusCode==200,
              http.mimeType?.hasPrefix("image/")==true, http.expectedContentLength<2_097_152 else{return nil}
        var data=Data()
        for try await byte in bytes {
            guard data.count<2_097_152 else{return nil}
            data.append(byte)
        }
        return data
    }
}

private struct AccountPhoto:View {
    let profile: Tailnet
    @State private var image:NSImage?
    @AppStorage("tsProfilePhoto") var enabled=true
    private var url:URL? {enabled ? profile.photo:nil}
    private var monogram:String {
        let name=profile.title.split(whereSeparator:{$0==" " || $0=="@"})
        let text=profile.displayName.contains(" ") ? name.prefix(2).compactMap(\.first):Array((name.first ?? "").prefix(1))
        return String(text).uppercased()
    }
    var body:some View{
        ZStack{
            Circle().fill(LinearGradient(colors:[.orange,Color(red:0.85,green:0.31,blue:0.05)],startPoint:.topLeading,endPoint:.bottomTrailing))
            if let image {
                Image(nsImage:image).resizable().scaledToFill()
            }else if profile.login.isEmpty{
                Image(systemName:"person.fill").font(.system(size:27,weight:.medium)).foregroundStyle(.white)
            }else{
                Text(monogram).font(.system(size:23,weight:.semibold,design:.rounded)).foregroundStyle(.white)
            }
        }.frame(width:60,height:60).clipShape(Circle())
        .overlay(Circle().stroke(.primary.opacity(0.08),lineWidth:0.6)).accessibilityHidden(true)
        .task(id:url){
            image=nil
            guard let url, let data=try? await PhotoPolicy.download(url),!Task.isCancelled,
                  let source=CGImageSourceCreateWithData(data as CFData,nil) else{return}
            let options:[CFString:Any]=[kCGImageSourceCreateThumbnailFromImageAlways:true,
                                        kCGImageSourceThumbnailMaxPixelSize:160,kCGImageSourceCreateThumbnailWithTransform:true]
            guard let thumb=CGImageSourceCreateThumbnailAtIndex(source,0,options as CFDictionary) else{return}
            image=NSImage(cgImage:thumb,size:NSSize(width:60,height:60))
        }
    }
}

private struct CopyText:View {
    let text:String
    var size:CGFloat=12.5
    @State private var copied=false
    var body:some View{
        if text.isEmpty||text=="—" {
            Tail("—")
        }else{
            Button{
                NSPasteboard.general.clearContents()
                copied=NSPasteboard.general.setString(text,forType:.string)
                DispatchQueue.main.asyncAfter(deadline:.now()+1.4){copied=false}
            }label:{
                HStack(spacing:6){
                    Text(text).font(.system(size:size,design:.monospaced)).lineLimit(2)
                        .truncationMode(.middle).multilineTextAlignment(.trailing)
                    Image(systemName:copied ? "checkmark":"doc.on.doc").font(.system(size:11.5,weight:.medium))
                        .foregroundStyle(copied ? Color.green:Color.secondary)
                }.contentShape(Rectangle())
            }.buttonStyle(.plain).help(copied ? "已复制":"复制 "+text).accessibilityLabel("复制 "+text)
        }
    }
}

private struct DeviceDetail:View {
    let device:TailDevice
    @ObservedObject var probes:DeviceProbes
    @Environment(\.dismiss) private var close
    var body:some View {
        VStack(spacing:16){
            HStack(spacing:14){
                Image(systemName:device.symbol).font(.system(size:27,weight:.regular)).foregroundStyle(.secondary)
                VStack(alignment:.leading,spacing:4){
                    Text(device.name).font(.title2.weight(.semibold)).lineLimit(2).textSelection(.enabled)
                    Text(device.role).foregroundStyle(.secondary)
                }
                Spacer()
                StatusText(device.online ? "在线":"离线",device.online ? .green:.gray)
            }
            ScrollView{
                VStack(spacing:14){
                    BoxGroup {
                        Item("IPv4"){CopyText(text:device.ipv4)}
                        Line(inset:16)
                        Item("IPv6"){CopyText(text:device.ipv6)}
                        Line(inset:16)
                        Item("DNS 名称"){CopyText(text:device.dnsName)}
                    }
                    BoxGroup {
                        Item("操作系统"){Tail(device.os.isEmpty ? "未知":device.os)}
                        if !device.isLocal {
                            Line(inset:16)
                            Item("连接路径"){Tail(probes.recent(device)?.value.summary ?? device.path)}
                            if let last=device.online ? device.handshake:device.seen{
                                Line(inset:16)
                                Item(device.online ? "上次握手":"最后在线"){Tail(last.formatted(date:.abbreviated,time:.standard))}
                            }
                        }
                        if let e=device.expiry {
                            Line(inset:16)
                            Item("设备密钥到期"){Tail(e.formatted(date:.abbreviated,time:.shortened))}
                        }
                        if !device.primary.isEmpty{
                            Line(inset:16)
                            Item("主路由"){Tail(device.primary.joined(separator:"、"))}
                        }
                    }
                }
            }.scrollContentBackground(.hidden)
            HStack{
                if !device.isLocal{
                    if probes.working.contains(device.id){ ProgressView().controlSize(.small) }
                    Button("测试连接"){probes.check(device)}.disabled(!device.online || probes.working.contains(device.id))
                }
                Spacer();Button("完成"){close()}.keyboardShortcut(.defaultAction)
            }
        }.padding(22).frame(width:540,height:528)
    }
}

struct TailnetPage:View {
    @EnvironmentObject var s:Store
    @StateObject private var probes=DeviceProbes()
    @State private var selection:TailDevice?
    @State private var tab=0
    @State private var filter=""
    @State private var opened=false

    private var t:Tailnet{s.last.tailnet}
    private var link:LocalLink{s.last.localLink}
    private var devices:[TailDevice]{
        t.devices.filter{ d in
            filter.isEmpty || [d.name,d.ipv4,d.ipv6,d.dnsName,d.role].contains{$0.localizedCaseInsensitiveContains(filter)}
        }
    }
    private func openTailscale(){
        guard !s.preview else{return}
        let cfg=NSWorkspace.OpenConfiguration()
        cfg.activates=true
        let file=URL(fileURLWithPath:Local.ts).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        NSWorkspace.shared.openApplication(at:file,configuration:cfg){app,error in
            Task{@MainActor in
                guard error==nil && app != nil else{s.fail("未能打开 Tailscale。请检查它是否安装在“应用程序”中。");return}
                opened=true
                s.refresh()
            }
        }
    }
    private func openAdmin(){
        guard !s.preview else{return}
        if let u=URL(string:"https://console.tailscale.com/admin/machines"),!NSWorkspace.shared.open(u){s.fail("请检查默认浏览器设置。")}
    }
    private func flag(_ value:Bool?)->String{
        guard let value else{return "未读取"}
        return value ? "已开启":"已关闭"
    }
    private func meta(_ label:String,_ value:String)->some View{
        VStack(alignment:.leading,spacing:5){
            Text(label).foregroundStyle(.secondary).font(.system(size:12))
            Text(value.isEmpty ? "—":value).font(.system(size:13.5,weight:.medium))
                .lineLimit(1).truncationMode(.middle).textSelection(.enabled).help(value)
        }.frame(maxWidth:.infinity,alignment:.leading)
    }
    private var account: some View{
        VStack(spacing:0){
            HStack(spacing:16){
                AccountPhoto(profile:t)
                VStack(alignment:.leading,spacing:5){
                    Text(t.title).font(.system(size:20,weight:.semibold)).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                    if !t.login.isEmpty && t.login != t.title {
                        Text(t.login).font(.callout).foregroundStyle(.secondary).textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                    }
                    StatusText(t.state.rawValue,t.state == .running ? .green:.orange)
                }.frame(maxWidth:.infinity,alignment:.leading)
                VStack(alignment:.trailing,spacing:9){
                    Button(action:openTailscale){
                        Label("打开 Tailscale",systemImage:"arrow.up.forward.app")
                            .font(.system(size:13,weight:.medium)).padding(.horizontal,4)
                    }.buttonStyle(.glass).controlSize(.large).disabled(t.state == .missing)
                    Button(action:openAdmin){
                        Label("网页管理台",systemImage:"safari").font(.system(size:12.5))
                    }.buttonStyle(.link).padding(.trailing,6)
                }.fixedSize()
            }.padding(.horizontal,21).padding(.vertical,15)
            .background(LinearGradient(colors:[.orange.opacity(0.08),.orange.opacity(0.02),.clear],startPoint:.topLeading,endPoint:.trailing))
            Divider().opacity(0.6)
            HStack(spacing:17){
                meta("Tailnet",t.name.isEmpty ? t.suffix:t.name)
                Divider().frame(height:31)
                meta("本机密钥到期",t.local?.expiry.map{$0.formatted(date:.abbreviated,time:.omitted)} ?? "未提供")
                Divider().frame(height:31)
                meta("客户端版本",t.version)
            }.padding(.horizontal,21).padding(.vertical,12)
        }.background(Color.pane,in:RoundedRectangle(cornerRadius:20))
            .clipShape(RoundedRectangle(cornerRadius:20))
            .overlay(RoundedRectangle(cornerRadius:20).stroke(Color.hair,lineWidth:0.7))
    }
    private var guidance:String?{
        if t.state == .missing{return "未找到 Tailscale。请从官方网站安装客户端。"}
        if opened {return "Tailscale 已唤起。登录、切换账号和客户端设置在 Mac 菜单栏的九点图标中。"}
        if t.local?.expired==true{return "这台 Mac 的授权已到期，请打开 Tailscale 重新认证。"}
        if t.state == .approval{return "此设备正在等待管理员批准。"}
        if t.state == .stopped || t.state == .login {return "请在 Tailscale 官方应用中连接或登录。"}
        if t.state == .unavailable {return "未能读取本机客户端。请打开 Tailscale 检查连接，再点刷新。"}
        if t.state == .offline{return "客户端正在运行，但这台 Mac 当前未在线。"}
        if s.last.displayWarnings>0{return "Tailscale 报告了 \(s.last.displayWarnings) 项提示，可在官方应用中查看详情。"}
        return nil
    }
    private var exitCard:some View {
        let r=s.last
        let peer=r.exitPeer(s.settings)
        let candidate=t.exitState == .inactive
        let selected=t.exitState == .selected || t.exitState == .active || t.exitState == .unreachable
        let title=candidate ? "备用节点" : selected ? "已选节点" : "出口节点"
        let name=peer?.name ?? (selected ? "未列出名称" : candidate ? "暂无" : "—")
        let route=r.usingExit ? (r.split ? "智能分流":"经出口节点") : selected ? "默认路由未确认" : r.headline
        let tone:Color=r.usingExit ? .green : (candidate || t.exitState == .disconnected ? .secondary:.orange)
        let path=peer.map{probes.recent($0)?.value.summary ?? $0.path} ?? "—"
        return BoxGroup {
            VStack(alignment:.leading,spacing:12){
                HStack(spacing:12) {
                    Label("Exit Node",systemImage:"arrow.up.right.circle")
                        .font(.system(size:15,weight:.semibold)).accessibilityAddTraits(.isHeader)
                    StatusText(r.exitDisplay,tone)
                    Spacer()
                    Button("网络模式"){s.page = .mode}
                }
                HStack(spacing:17) {
                    meta(title,name)
                    Divider().frame(height:31)
                    HStack(spacing:3){
                        meta("节点连接",t.exitState == .selected ? "状态待确认":path)
                        if let peer,peer.online {
                            if probes.working.contains(peer.id){ProgressView().controlSize(.small)}
                            else{
                                Button{probes.check(peer)}label:{Image(systemName:"waveform.path.ecg").frame(width:22,height:24)}
                                    .buttonStyle(.borderless).help("测试节点连接和延迟").accessibilityLabel("测试出口节点连接")
                            }
                        }
                    }.frame(maxWidth:.infinity)
                    Divider().frame(height:31)
                    meta("流量路径",r.internet=="—" ? route : route+" · "+r.internet)
                }
            }.padding(.horizontal,21).padding(.vertical,14)
        }
    }
    private func pingControl(_ d:TailDevice)->some View{
        HStack(spacing:10){
            if probes.working.contains(d.id){
                ProgressView().controlSize(.small)
            }else{
                let result=probes.recent(d)
                VStack(alignment:.trailing,spacing:3){
                    Text(result?.value.summary ?? d.path).font(.system(size:12.5,weight:.medium))
                        .foregroundStyle(result?.value.ms==nil && result != nil ? Color.orange:Color.secondary)
                    if let result{Text(result.date.formatted(date:.omitted,time:.standard)).font(.caption).foregroundStyle(.secondary)}
                }
                if !d.isLocal{
                    Button{probes.check(d)}label:{Image(systemName:"waveform.path.ecg").frame(width:26,height:25)}
                        .buttonStyle(.borderless).disabled(!d.online).help("测试连接和延迟").accessibilityLabel("测试连接到 "+d.name)
                }
            }
        }
    }
    private func deviceRow(_ d:TailDevice) -> some View {
        HStack(spacing:12){
            Button{selection=d}label:{
                HStack(spacing:11){
                    ZStack(alignment:.bottomTrailing){
                        Image(systemName:d.symbol).font(.system(size:17)).frame(width:32,height:32)
                            .background(.secondary.opacity(0.08),in:Circle())
                        Circle().fill(d.online ? Color.green:.gray).frame(width:9,height:9)
                            .overlay(Circle().stroke(Color.pane,lineWidth:1.5))
                    }
                    VStack(alignment:.leading,spacing:3){
                        Text(d.name).font(.system(size:13.5,weight:.medium)).lineLimit(1).truncationMode(.middle)
                        Text(d.role).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                    }
                }.frame(maxWidth:.infinity,alignment:.leading).contentShape(Rectangle())
            }.buttonStyle(.plain).help("查看设备详情").accessibilityLabel("\(d.name)，\(d.role)，\(d.online ? "在线":"离线")")
            if !d.ip.isEmpty {CopyText(text:d.ip,size:12).frame(maxWidth:155,alignment:.leading)}
            pingControl(d).frame(width:168,alignment:.trailing)
            Button{selection=d}label:{Image(systemName:"chevron.right").font(.system(size:11,weight:.semibold)).foregroundStyle(.secondary).frame(width:16,height:24)}
                .buttonStyle(.plain).help("设备详情").accessibilityLabel("查看 "+d.name)
        }.padding(.vertical,12).padding(.horizontal,16)
    }
    @ViewBuilder private var inventory:some View{
        if t.devices.isEmpty{
            ContentUnavailableView("暂无可见设备",systemImage:"laptopcomputer",description:Text("连接 Tailscale 后，在这里查看设备和连接路径。")).frame(minHeight:155)
        }else{
            BoxGroup("设备 · \(t.devices.filter(\.online).count) / \(t.devices.count) 在线"){
                if t.devices.count>6 || !filter.isEmpty{
                    TextField("筛选名称或 IP",text:$filter).textFieldStyle(.roundedBorder).padding(12)
                }
                if devices.isEmpty{
                    Text("没有匹配的设备").foregroundStyle(.secondary).padding(18)
                }else{
                    let first=devices.first?.id
                    LazyVStack(spacing:0) {
                        ForEach(devices){d in
                            if d.id != first {Line(inset:59)}
                            deviceRow(d)
                        }
                    }
                }
            }
        }
    }
    @ViewBuilder private var details:some View{
        BoxGroup("本机与局域网"){
            Item("网络",s.last.device,link.interfaceLabel=="Wi-Fi" ? "wifi":"network"){
                Tail(link.interfaceLabel=="Wi-Fi" ? link.ssid ?? "Wi-Fi · 系统未提供网名":link.interfaceLabel)
            }
            Line()
            Item("局域网 IPv4","","laptopcomputer"){CopyText(text:s.last.here)}
            Line()
            Item("网关",s.last.mac,"wifi.router"){CopyText(text:s.last.gateway)}
            Line()
            Item("网卡 DNS","","network"){Tail(link.linkDNS.isEmpty ? "未提供":link.linkDNS.joined(separator:" · "))}
        }
        BoxGroup("Tailscale 网络"){
            Item("本机设备名"){Tail(t.local?.name ?? "—")}
            Line(inset:16)
            Item("IPv4"){CopyText(text:t.local?.ipv4 ?? "")}
            Line(inset:16)
            Item("IPv6"){CopyText(text:t.local?.ipv6 ?? "")}
            Line(inset:16)
            Item("本机 DNS 名称"){CopyText(text:t.local?.dnsName ?? "")}
            Line(inset:16)
            Item("MagicDNS",t.suffix){Tail(flag(t.magic))}
            Line(inset:16)
            Item("接受 Tailscale DNS"){Tail(flag(t.acceptDNS))}
            Line(inset:16)
            Item("系统解析器"){Tail(link.systemDNS.isEmpty ? "未提供":link.systemDNS.joined(separator:" · "))}
        }
        BoxGroup("子网路由",foot:"已发布的网段与这台 Mac 真正接收的路由分开显示。自动模式下，在 Base Network 内优先使用本地网络。"){
            Item("接受子网路由"){Tail(flag(t.acceptRoutes))}
            if t.routes.isEmpty{Line(inset:16);Item("可见主路由"){Tail("暂无")}}
            ForEach(t.routes){route in
                Line(inset:16)
                Item(route.cidr,route.deviceName){
                    StatusText(route.interface.map{"已接收 · "+$0} ?? (t.acceptRoutes==false ? "未接收":"未确认安装"),route.installed ? .green:.secondary)
                }
            }
        }
    }
    var body:some View{
        Detail{
            account
            if let guidance {
                HStack{
                    Hint(guidance)
                    if t.state == .missing{Link("下载客户端",destination:URL(string:"https://tailscale.com/download/mac")!)}
                }
            }
            exitCard
            HStack{
                Picker("显示内容",selection:$tab){Text("设备列表").tag(0);Text("网络详情").tag(1)}.labelsHidden().pickerStyle(.segmented).frame(width:216)
                Spacer()
                if let stamp=s.last.stamp{
                    Text("更新于 "+stamp.formatted(date:.omitted,time:.standard)).font(.callout).foregroundStyle(.secondary).monospacedDigit()
                }
            }.padding(.horizontal,2)
            if tab==0{inventory}else{details}
        }
        .onAppear{s.refresh()}
        .onChange(of:t.contextKey){selection=nil;probes.reset();filter=""}
        .onChange(of:s.last.gateway){probes.reset()}
        .sheet(item:$selection){item in
            if let d=t.devices.first(where:{$0.id==item.id}){
                DeviceDetail(device:d,probes:probes)
            }else{
                ContentUnavailableView("设备不再可见",systemImage:"questionmark.circle").frame(width:380,height:220)
            }
        }
    }
}
