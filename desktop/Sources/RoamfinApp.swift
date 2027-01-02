import SwiftUI
import Combine
import AppKit

struct Dashboard:View{
    @EnvironmentObject var s:Store
    @State private var visibility=NavigationSplitViewVisibility.all
    @AppStorage("pollSeconds") private var seconds=20
    @Environment(\.openWindow) var openWindow
    func link(_ page:Page)->some View {
        Label {Text(page.rawValue).font(.system(size:13.5,weight:s.page==page ? .medium:.regular))}
        icon:{
            Image(systemName:page.icon).symbolVariant(.none).symbolRenderingMode(.monochrome)
                .font(.system(size:16,weight:.regular)).frame(width:22,height:22)
                .foregroundStyle(.primary)
        }
            .tag(page).padding(.vertical,2.5)
    }
    private func service(_ name:String,_ health:ServiceHealth)->some View {
        StatusText(name,health == .normal ? .green:health == .failed ? .red:.gray)
            .fixedSize().help(name+" · "+health.rawValue+"。结合实际生效路径判断；待命表示当前模式不需要该服务。")
            .accessibilityLabel(name+"，"+health.rawValue)
            .accessibilityIdentifier("overview.service."+name)
    }
    var sidebar:some View{
        VStack(alignment:.leading,spacing:0){
            HStack(spacing:8){
                Image(nsImage:NSApplication.shared.applicationIconImage).resizable().frame(width:41,height:41)
                Text("Roamfin").font(.system(size:16,weight:.semibold)).lineLimit(1)
            }.padding(.leading,13).padding(.bottom,13).padding(.top,6)
            List(selection:$s.page){
                link(.overview)
                Section("网络"){ForEach(Page.network){link($0)}}
                Section("工具"){ForEach(Page.tools){link($0)}}
                Section("管理"){ForEach(Page.management){link($0)}}
            }.listStyle(.sidebar)
            VStack(alignment:.leading,spacing:6) {
                Divider().padding(.bottom,6)
                HStack(spacing:8){
                    Image(systemName:"laptopcomputer").font(.system(size:17)).foregroundStyle(.secondary)
                    VStack(alignment:.leading,spacing:3){
                        Text("这台 Mac").font(.system(size:12.5,weight:.medium))
                        Text(s.last.here).font(.system(size:11.5,design:.rounded)).foregroundStyle(.secondary).lineLimit(1)
                    }
                    Spacer()
                    Circle().fill(s.last.online ? Color.green:Color.secondary).frame(width:7,height:7)
                        .accessibilityLabel(s.last.online ? "Tailscale 已连接":"Tailscale 未连接")
                }
            }.padding(.horizontal,19).padding(.bottom,18)
        }.navigationSplitViewColumnWidth(min:214,ideal:228,max:270)
    }
    @ViewBuilder var detail:some View{
        switch s.page ?? .overview{
        case .overview:Overview()
        case .tailscale:TailnetPage()
        case .mode:ModePage()
        case .office:OfficePage()
        case .rules:RulesPage()
        case .lan:LANPage()
        case .tests:DiagnosticsPage()
        case .logs:LogsPage()
        case .create:BaseSetupPage(joining:false)
        case .join:BaseSetupPage(joining:true)
        case .settings:SettingsPage()
        }
    }
    var body:some View{
        NavigationSplitView(columnVisibility:$visibility){
            sidebar
        }detail:{
            detail.frame(maxWidth:.infinity,maxHeight:.infinity)
                .navigationTitle((s.page ?? .overview).rawValue)
                .toolbar{
                    if s.page == .overview {
                        ToolbarItem(placement:.primaryAction){
                            HStack(spacing:13){
                                service("自动切换服务",s.last.agentDisplayHealth)
                                service("分流服务",s.last.splitDisplayHealth)
                            }
                        }.sharedBackgroundVisibility(.hidden)
                        ToolbarSpacer(.fixed,placement:.primaryAction)
                    }
                    ToolbarItemGroup(placement:.primaryAction){
                        if s.preview && s.page != .overview {Text("示例数据").font(.callout).foregroundStyle(.secondary)}
                        if s.loading || s.busy{ProgressView().controlSize(.small)}
                        Button{ s.refreshWithLatency() }label:{Image(systemName:"arrow.clockwise")}
                            .help("刷新状态与延迟 (⌘R)").keyboardShortcut("r").disabled(s.loading || s.busy)
                        if s.page != .tests {
                            Button{s.page = .tests}label:{Label("网络诊断",systemImage:"waveform.path.ecg").labelStyle(.titleAndIcon)}.help("查看网络诊断")
                        }
                    }
                }
        }.navigationSplitViewStyle(.balanced)
            .frame(minWidth:875,minHeight:646)
            .sheet(item:$s.sheet){sheet in EditSheet(sheet,profile:s.settings).environmentObject(s)}
            .alert(item:$s.alert){item in
                let title=Text(item.title), message=Text(item.message)
                guard let q=item.confirmation else {
                    return Alert(title:title,message:message,dismissButton:.default(Text("好")))
                }
                let go:Alert.Button = q.destructive ? .destructive(Text(q.action),action:q.body):.default(Text(q.action),action:q.body)
                return Alert(title:title,message:message,primaryButton:go,secondaryButton:.cancel(Text("取消")))
            }
            .onAppear{s.refresh()}
    }
}
struct MenuPanel:View{
    @EnvironmentObject var s:Store
    @Environment(\.openWindow) var openWindow
    func show(_ p:Page,then action:(()->Void)?=nil){
        let popup=NSApp.keyWindow
        if let popup,popup.frame.width<500{popup.orderOut(nil)}
        s.page=p
        openWindow(id:"main")
        NSApp.activate(ignoringOtherApps:true)
        DispatchQueue.main.asyncAfter(deadline:.now()+0.2){action?()}
    }
    var body:some View{
        VStack(alignment:.leading,spacing:12){
            HStack{
                Image(nsImage:NSApp.applicationIconImage).resizable().frame(width:38,height:38)
                VStack(alignment:.leading,spacing:3){
                    Text(s.last.headline).font(.headline)
                    StatusText(s.last.locationSummary,s.last.good ? .green:.secondary)
                }
                Spacer()
            }
            Divider()
            Label(s.last.exitSummary,systemImage:"point.3.connected.trianglepath.dotted").foregroundStyle(.secondary)
            Button{show(.tailscale)}label:{
                HStack{
                    Label("Tailscale",systemImage:Page.tailscale.icon)
                    Spacer()
                    Text(s.last.tailnet.state.rawValue).foregroundStyle(.secondary).font(.callout)
                    Image(systemName:"chevron.right").font(.caption2).foregroundStyle(.secondary)
                }.contentShape(Rectangle())
            }.buttonStyle(.plain)
            Button("网络模式…"){show(.mode)}
            Divider()
            HStack{Button("打开 Roamfin"){show(.overview)};Spacer();Button("退出"){NSApp.terminate(nil)}}.buttonStyle(.borderless)
        }.padding(16).frame(width:286).onAppear{s.refresh()}
    }
}
#if !RENDER
@main struct RoamfinApp:App{
    private static let menuIcon:NSImage = {
        let icon=NSImage(contentsOf:Local.resource("Menu.png")) ?? NSImage(systemSymbolName:"water.waves",accessibilityDescription:"Roamfin") ?? NSImage()
        icon.size=NSSize(width:19,height:19)
        icon.isTemplate=true
        return icon
    }()
    @StateObject private var store=Store()
    @AppStorage("style") var style=0
    @AppStorage("showMenu") var showMenu=true
    @Environment(\.openWindow) private var openWindow
    let timer=Timer.publish(every:5,on:.main,in:.common).autoconnect()
    func theme(){
        NSApp.appearance=style==0 ? nil:NSAppearance(named:style==1 ? .aqua:.darkAqua)
    }
    var body:some Scene {
        Window("Roamfin",id:"main"){
            Dashboard().environmentObject(store)
                .onOpenURL { url in
                    guard url.isFileURL && url.pathExtension.lowercased() == "roamfin" else { return }
                    store.incomingProfileURL = url; store.page = .join
                }
                .onAppear{theme()}
                .onReceive(NSWorkspace.shared.notificationCenter.publisher(for:NSWorkspace.didWakeNotification)){_ in store.scheduleNetworkRefresh(wake:true)}
                .onChange(of:style){theme()}
                .onReceive(timer){time in
                    let interval=UserDefaults.standard.integer(forKey:"pollSeconds")
                    let age=time.timeIntervalSince(store.last.stamp ?? .distantPast)
                    if store.page == .overview || store.page == .mode {
                        if age >= (store.genericProfile?.saved == true ? 4:9) {store.refresh(healthOnly:true)}
                    } else if age>=Double(interval>0 ? interval:20)-0.5 {store.refresh()}
                }
        }.defaultSize(width:991,height:745)
        .windowToolbarStyle(.unified)
        .commands{
            CommandGroup(replacing:.appSettings){
                Button("设置…"){store.page = .settings;openWindow(id:"main");NSApp.activate(ignoringOtherApps:true)}.keyboardShortcut(",")
            }
            CommandMenu("网络"){
                ForEach(Array(Page.allCases.prefix(9).enumerated()),id:\.offset){i,p in
                    Button(p.rawValue){store.page=p;openWindow(id:"main")}.keyboardShortcut(KeyEquivalent(Character(String(i+1))))
                }
                Divider()
                ForEach([Page.create,Page.join]){ p in
                    Button(p.rawValue){store.page=p;openWindow(id:"main")}
                }
            }
        }
        MenuBarExtra(isInserted:$showMenu){
            MenuPanel().environmentObject(store)
        } label:{
            Image(nsImage:Self.menuIcon).accessibilityLabel("Roamfin")
        }.menuBarExtraStyle(.window)
    }
}
#endif
