import SwiftUI
import AppKit
import ServiceManagement
import UniformTypeIdentifiers

struct DiagnosticsPage:View {
    @EnvironmentObject var s:Store
    var canEdit:Bool { !s.busy && s.readyToManage }
    let icons=["网关连接":"wifi.router","DNS 解析":"globe","百度":"network","Google":"network","ChatGPT":"bubble.left.and.bubble.right"]
    var body:some View{
        Detail{
            GenericInstallControls()
            GenericRemovalControls()
            BoxGroup{
                HStack(spacing:14){
                    Image(systemName:"waveform.path.ecg.rectangle.fill").font(.system(size:34)).foregroundStyle(.blue.gradient)
                    VStack(alignment:.leading,spacing:4){
                        Text("网络连通性").font(.headline)
                        Text(s.diagnosing ? "正在检测…" : s.lastTest.map{"上次检测  ·  "+$0.formatted(date:.omitted,time:.standard)} ?? "检测不会修改路由或切换出口。")
                            .foregroundStyle(.secondary).font(.callout)
                    }
                    Spacer()
                    if s.diagnosing{ProgressView().controlSize(.small)}
                    Button(s.lastTest == nil ? "开始诊断":"重新诊断"){s.runDiagnostics()}.disabled(s.diagnosing).buttonStyle(.borderedProminent)
                }.padding(18)
                if s.diagnosing{ProgressView(value:Double(s.results.count),total:Double(s.diagnosticKeys.count)).padding(.horizontal,18).padding(.bottom,14)}
            }
            BoxGroup("检测项目",foot:(s.evidenceBound ? "使用当前已核对的 Tailscale 出口检查网关和 DNS。":"未绑定，仅检查 DNS 和网站。")+"网站检测通过 IPv4 发出无登录凭据的 HTTPS 请求，并显示系统选用的网卡。"){
                ForEach(s.diagnosticKeys,id:\.self){key in
                    if key != s.diagnosticKeys.first{Line()}
                    Item(key,"",icons[key] ?? "network",key=="网关连接" ? .teal:.blue) {
                        if let result=s.results[key]{StatusText(result.value,result.good ? .green:.orange)}
                        else if s.diagnosing{ProgressView().controlSize(.small)}else{Tail("未检测")}
                    }
                }
            }
            BoxGroup("路由与验收"){
                Item("国内目标",s.hasGeneric ? (s.genericProfile?.ruleSample ?? "无有效签名样本") : "180.101.49.44","arrow.up.forward",.green){Tail(s.last.branch)}
                Line()
                Item("公网默认路由",s.last.exitName.isEmpty ? "未使用出口节点":s.last.exitName,"network",.indigo){Tail(s.last.internet)}
                Line()
                if s.hasGeneric{Item("通用后台验收","实际产品验收须独立执行"){Tail("未进行正式真机验收")}}else{
                Item("旧版安装时验收",s.last.testTime.map{$0.formatted(date:.abbreviated,time:.shortened)} ?? "暂无记录","checklist",.gray){
                    if s.last.report.isEmpty{Tail("未检测")}else{
                        StatusText(s.last.report,s.last.report=="通过" ? .green:.orange)
                        Button("详情"){s.page = .logs; s.logType=2}
                    }
                }
                }
            }
            Integration()
            if s.hasGeneric{
            BoxGroup("通用后台实际状态",foot:"只展示新后台独立的身份和时效核验。旧版管理控件不参与通用配置。"){
                Item("特权路由后台",s.genericProfile?.runtimeState ?? "尚未激活"){Tail(s.genericProfile?.workerFresh()==true ? "已观察":"未确认")}
                Line()
                Item("用户代理",s.genericProfile?.agentState ?? "尚未激活"){Tail(s.genericProfile?.agentFresh()==true ? "已观察":"未确认")}
            }
            }else{
            BoxGroup("旧版后台服务",foot:"更换组件仅限 Base Network，并且不能正在使用出口。移除操作会保留配置和日志。"){
                Item("用户代理",s.last.generationLabel,"arrow.triangle.2.circlepath",.blue){
                    StatusText(s.last.running ? "运行中":"未运行",s.last.running ? .green:.orange)
                    Menu("管理"){
                        if !s.last.isCurrent {Button("启用图形版管理…"){s.install()}.disabled(s.last.version=="unknown")}
                        else{Button("恢复原有代理…"){
                            s.confirm("恢复原有用户代理？","恢复已校验的备份并短暂重启登录服务。原版使用固定的自动模式，不读取图形版设置。",action:"恢复"){s.execute("原有代理已恢复"){try ServiceController.restore()}}
                        }}
                        Button("移除用户代理…",role:.destructive){
                            s.confirm("停止并归档用户代理？","将停止自动切换。配置及日志保留，Tailscale 保持现状。",action:"移除",danger:true){s.execute("用户代理已归档"){try ServiceController.uninstall()}}
                        }.disabled(!["current","legacy"].contains(s.last.version))
                    }.disabled(!canEdit).frame(width:85)
                }
                Line()
                Item("登录时启动用户代理","停用会同时停止当前自动切换。","bolt.fill",.orange){
                    Toggle("启动用户代理",isOn:Binding(get:{s.last.userEnabled},set:{enabled in
                        s.confirm(enabled ? "启动用户代理？":"停用用户代理？",enabled ? "将按已保存的设置管理本机网络。":"停止当前代理并取消登录时自动运行。",action:enabled ? "启动":"停用"){
                            s.execute("服务状态已更新"){try ServiceController.setEnabled(enabled)}
                        }
                    })).labelsHidden().toggleStyle(.switch).disabled(!canEdit || !["legacy","current"].contains(s.last.version))
                }
                Line()
                Item("国内路由组件","管理 IPv4 直连路由","arrow.left.arrow.right",.indigo){
                    StatusText(s.last.worker ? "运行中":"未运行",s.last.worker ? .green:.orange)
                    Menu("管理"){
                        Button("安装路由组件…"){s.confirm("打开系统安装器？","此组件需要本机管理员认证。已有匹配版本将保留。",action:"打开"){s.openPackage("RouteHelper")}}
                        Button("移除路由组件…",role:.destructive){s.confirm("打开组件卸载器？","请先移除用户代理。系统安装器中的「安装」按钮会执行卸载程序，备份并移除路由服务。",action:"继续",danger:true){s.openPackage("UninstallRoutes")}}
                            .disabled(s.last.version != "missing" || !s.last.worker)
                    }.frame(width:85).disabled(!canEdit)
                }
                if !s.readyToManage{Hint("请先连接 Base Network，取消当前出口并等待测试结束。").padding(14)}
            }
            }
        }
    }
}

struct LogsPage:View {
    @EnvironmentObject var s:Store
    @State private var query=""
    @State private var raw=""
    var lines:[String]{
        let all=s.logType==0 ? s.events:raw.split(separator:"\n").reversed().map(String.init)
        return all.filter{query.isEmpty || $0.localizedCaseInsensitiveContains(query)}
    }
    var body:some View{
        VStack(spacing:15){
            HStack{
                Picker("日志",selection:$s.logType){
                    Text("全部运行").tag(0);Text("自动切换").tag(1);Text("安装验收").tag(2);Text("路由服务").tag(3)
                }.pickerStyle(.segmented).labelsHidden().frame(maxWidth:390)
                Spacer()
                Button{export()}label:{Label("导出",systemImage:"square.and.arrow.up")}.disabled(lines.isEmpty)
            }
            HStack{
                Image(systemName:"magnifyingglass").foregroundStyle(.secondary)
                TextField("搜索日志",text:$query).textFieldStyle(.plain)
                if !query.isEmpty{Button{query=""}label:{Image(systemName:"xmark.circle.fill")}.buttonStyle(.plain)}
            }.padding(9).background(Color.pane,in:RoundedRectangle(cornerRadius:10))
            if lines.isEmpty{
                ContentUnavailableView(query.isEmpty ? "暂无记录":"没有匹配的日志",systemImage:"doc.text.magnifyingglass")
            }else{
                ScrollView{
                    LazyVStack(alignment:.leading,spacing:0){
                        ForEach(Array(lines.enumerated()),id:\.offset){i,line in
                            let day=line.hasPrefix("20") && line.count>20
                            let n=day ? 19:8
                            let dated=line.prefix(n).contains(":")
                            let isError=["fail","killed","error","超时","失败","异常"].contains(where:line.lowercased().contains)
                            VStack(alignment:.leading,spacing:5){
                                if dated{Text(line.prefix(n)).font(.system(size:11.5,design:.monospaced)).foregroundStyle(.secondary)}
                                Text(dated ? String(line.dropFirst(n+1)):line)
                                    .font(.system(size:13,design:s.logType==2 ? .monospaced:.default))
                                    .foregroundStyle(isError ? Color.orange:Color.primary).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
                            }.padding(.vertical,12).frame(maxWidth:.infinity,alignment:.leading)
                            Divider()
                        }
                    }.padding(.horizontal,18)
                }.background(Color.pane,in:RoundedRectangle(cornerRadius:16)).clipShape(RoundedRectangle(cornerRadius:16))
            }
            HStack{Text("最近 \(lines.count) 条 · 仅存于本机").font(.callout).foregroundStyle(.secondary);Spacer();Button("在访达中显示"){NSWorkspace.shared.open(Local.dir)}.disabled(s.preview)}
        }.padding(.horizontal,28).padding(.vertical,20)
        .onAppear{read()}.onChange(of:s.logType){read()}.onChange(of:s.last.stamp){read()}
    }
    func read(){
        if s.preview{raw=s.events.joined(separator:"\n");return}
        switch s.logType{
        case 1:raw=Local.lastLines(Local.path("agent.log"))
        case 2:raw=Local.lastLines(Local.path("install-verify.log"))
        case 3:raw=Local.lastLines(URL(fileURLWithPath:"/var/log/io.github.tiezbro.roamfin.routes.log"))
        default:raw=""
        }
    }
    func export(){
        let panel=NSSavePanel()
        panel.nameFieldStringValue="Roamfin 日志.txt"
        panel.allowedContentTypes=[.plainText]
        if panel.runModal() == .OK,let url=panel.url{
            do{try lines.joined(separator:"\n").write(to:url,atomically:true,encoding:.utf8)}catch{s.fail(error.localizedDescription)}
        }
    }
}

struct SettingsPage:View{
    @EnvironmentObject var s:Store
    @AppStorage("reduceMotion") private var reduceMotion=false
    @AppStorage("style") var style=0
    @AppStorage("showMenu") var showMenu=true
    @AppStorage("pollSeconds") var seconds=20
    var body:some View{
        Detail{
            BoxGroup("通用"){
                Item("外观","","circle.lefthalf.filled",.indigo){
                    Picker("外观",selection:$style){
                        Text("跟随系统").tag(0);Text("浅色").tag(1);Text("深色").tag(2)
                    }.labelsHidden().pickerStyle(.segmented).frame(width:215)
                }
                Line()
                Item("减少动态效果","停用鱼鳍与拓扑动画。始终尊重系统的减少动态效果偏好。","figure.walk.motion"){
                    Toggle("减少动态效果",isOn:$reduceMotion).labelsHidden().toggleStyle(.switch)
                }
                Line()
                Item("在菜单栏显示","","menubar.rectangle",.blue){
                    Toggle("菜单栏",isOn:$showMenu).labelsHidden().toggleStyle(.switch)
                }
                Line()
                Item("登录时打开应用","后台网络服务单独管理。","macwindow",.teal){
                    Toggle("登录时打开应用",isOn:Binding(get:{s.uiLogin},set:s.login)).labelsHidden().toggleStyle(.switch)
                }
                Line()
                Item("界面刷新间隔","","clock",.gray){
                    Picker("刷新",selection:$seconds){ForEach([10,20,60],id:\.self){Text("\($0) 秒").tag($0)}}.labelsHidden().frame(width:112)
                }
            }
            BoxGroup("关于"){
                Item("Roamfin","版本 "+((Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? "0.2.0")+"  ·  Apple 芯片","info.circle",.blue){
                    Button("选择更新包…"){update()}.disabled(s.preview || (s.readOnly && !s.hasGeneric))
                    Button("使用说明"){NSWorkspace.shared.open(Local.resource("Guide.html"))}.disabled(s.preview)
                }
            }
        }
    }
    func update(){
        guard !s.preview && (!s.readOnly || s.hasGeneric) else{return}
        let panel=NSOpenPanel()
        panel.title="选择新版 Roamfin 安装包"
        panel.allowsMultipleSelection=false
        panel.allowedContentTypes=[UTType(filenameExtension:"pkg")!]
        guard panel.runModal() == .OK,let url=panel.url else{return}
        guard url.lastPathComponent.hasPrefix("Roamfin-") else{return s.fail("请选择 Roamfin 的本地 .pkg 安装包。")}
        s.confirm("用系统安装器打开这个文件？",url.path+"\n仅使用可信来源的安装包，并在系统安装器中核对版本和来源。",action:"打开安装器"){NSWorkspace.shared.open(url)}
    }
}
