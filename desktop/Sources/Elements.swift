import SwiftUI
import AppKit

extension Color {
    static let ink=Color(nsColor:.labelColor)
    static let pageBG=Color(nsColor:.windowBackgroundColor)
    static let pane=Color(nsColor:.controlBackgroundColor)
    static let hair=Color(nsColor:.separatorColor).opacity(0.50)
}
struct Glyph:View {
    let symbol:String
    var size:CGFloat=29
    init(_ symbol:String, _ size:CGFloat=29){
        self.symbol=symbol.replacingOccurrences(of:".fill",with:"")
        self.size=size
    }
    var body:some View{
        Image(systemName:symbol).symbolRenderingMode(.monochrome)
            .symbolVariant(.none).font(.system(size:size*0.59,weight:.regular))
            .foregroundStyle(.primary.opacity(0.78))
            .frame(width:size,height:size).accessibilityHidden(true)
    }
}
struct StatusText:View {
    let text:String
    let tone:Color
    init(_ title:String,_ tint:Color = .green){text=title;tone=tint}
    var body:some View{HStack(spacing:7){
        Circle().fill(tone).frame(width:8,height:8).overlay(Circle().stroke(.primary.opacity(0.06),lineWidth:0.6))
        Text(text).font(.system(size:12,weight:.medium))
    }.accessibilityElement(children:.combine)}
}

struct BoxGroup<Content:View>:View {
    var title:String
    var foot:String
    @ViewBuilder var content:Content
    init(_ title:String="",foot:String="",@ViewBuilder _ content:()->Content){self.title=title;self.foot=foot;self.content=content()}
    var body:some View{
        VStack(alignment:.leading,spacing:9) {
            if !title.isEmpty{Text(title).font(.system(size:14,weight:.semibold)).padding(.leading,3).accessibilityAddTraits(.isHeader)}
            VStack(spacing:0){content}
                .frame(maxWidth:.infinity,alignment:.leading)
                .background(Color.pane,in:RoundedRectangle(cornerRadius:16,style:.continuous))
                .overlay(RoundedRectangle(cornerRadius:16,style:.continuous).stroke(Color.hair,lineWidth:0.7))
            if !foot.isEmpty{Text(foot).font(.system(size:12)).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true).padding(.horizontal,4)}
        }
    }
}
struct Line:View {
    var inset:CGFloat = 57
    var body:some View{Divider().opacity(0.67).padding(.leading,inset).padding(.trailing,16)}
}
struct Item<T:View>:View{
    let title:String, sub:String, symbol:String
    var tone:Color
    let value:T
    init(_ title:String,_ sub:String="",_ symbol:String="",_ tone:Color = .blue,@ViewBuilder value:()->T){
        self.title=title;self.sub=sub;self.symbol=symbol;self.tone=tone;self.value=value()
    }
    var body:some View{
        HStack(spacing:12){
            if !symbol.isEmpty{Glyph(symbol,28)}
            VStack(alignment:.leading,spacing:3){
                Text(title).font(.system(size:13.5,weight:.medium))
                if !sub.isEmpty{Text(sub).font(.system(size:12)).foregroundStyle(.secondary).lineLimit(3).fixedSize(horizontal:false,vertical:true)}
            }
            Spacer(minLength:8)
            value
        }.padding(.horizontal,17).padding(.vertical,11).frame(minHeight:50)
    }
}
struct Tail:View{
    let title:String
    init(_ s:String){title=s}
    var body:some View{Text(title).font(.system(size:13)).foregroundStyle(.secondary).textSelection(.enabled).lineLimit(2).multilineTextAlignment(.trailing)}
}
struct Arrow:View{
    var text=""
    var body:some View{HStack(spacing:9){if !text.isEmpty{Text(text).font(.system(size:13)).foregroundStyle(.secondary)}
        Image(systemName:"chevron.right").font(.system(size:11,weight:.semibold)).foregroundStyle(.tertiary)
    }}
}
struct Detail<Content:View>:View{
    let content:Content
    init(@ViewBuilder content:()->Content){self.content=content()}
    var body:some View{
        ScrollView{
            VStack(alignment:.leading,spacing:24){content}
            .frame(maxWidth:800,alignment:.leading)
            .padding(.horizontal,32).padding(.top,20).padding(.bottom,32)
            .frame(maxWidth:.infinity)
        }
    }
}
struct Hint:View{
    let text:String
    let symbol:String
    init(_ text:String,_ sym:String="info.circle"){self.text=text;symbol=sym}
    var body:some View{
        Label{textView} icon:{Image(systemName:symbol)}.foregroundStyle(.secondary).font(.system(size:12)).fixedSize(horizontal:false,vertical:true).padding(.horizontal,3)
    }
    var textView:some View{Text(text)}
}
struct Integration:View{
    @EnvironmentObject var s:Store
    var body:some View{
        if s.readOnly{
            Hint("当前为只读版本，可查看本机与 Tailscale 状态。自动切换与路由管理需要使用本机配置重新构建。","lock")
        }else if s.last.version=="legacy" || s.last.version=="missing"{
            BoxGroup {
                Item(s.last.version=="legacy" ? "正在使用原有服务":"启用网络管理","当前可查看状态。修改网络配置前，请先在办公室启用图形版管理。","square.stack.3d.up.fill",.blue){
                    Button("启用管理…"){s.install()}.disabled(s.busy)
                }
            }
        }else if s.last.version=="unknown" || s.last.configProblem {
            Hint("服务版本或设置无法识别，已停止写入。现有网络保持不变。","exclamationmark.triangle")
        }
    }
}

private struct HeroArt:View {
    @Environment(\.colorScheme) private var scheme
    // This bundle ships standalone PNGs, without an asset catalog.
    private static let daylight=NSImage(contentsOf:Local.resource("Surf.png"))
    private static let night=NSImage(contentsOf:Local.resource("SurfDark.png"))
    var body:some View {
        GeometryReader { geo in
            let width=min(geo.size.width * 0.72, geo.size.height * 2.52)
            if let image=scheme == .dark ? Self.night : Self.daylight {
                Image(nsImage:image).renderingMode(.original).resizable().scaledToFill()
                    .frame(width:width,height:geo.size.height,alignment:.trailing)
                    .clipped()
                    .mask(LinearGradient(stops:[.init(color:.clear,location:0),.init(color:.black,location:0.42)],
                                         startPoint:.leading,endPoint:.trailing))
                    .frame(maxWidth:.infinity,alignment:.trailing)
            }
        }
        .background(scheme == .dark ? Color(white:0.145) : Color(red:1,green:0.983,blue:0.962))
        .allowsHitTesting(false).accessibilityHidden(true)
    }
}

struct Overview:View {
    @EnvironmentObject var s:Store
    var r:Reading{s.last}
    func stat(_ key:String,_ text:String,_ icon:String) -> some View{
        VStack(alignment:.leading,spacing:7){
            HStack(spacing:5){Image(systemName:icon).foregroundStyle(.secondary);Text(key).foregroundStyle(.secondary)}.font(.system(size:12))
            Text(text).font(.system(size:16,weight:.semibold,design:.rounded)).lineLimit(1).minimumScaleFactor(0.8).textSelection(.enabled)
        }.padding(.leading,18).frame(maxWidth:.infinity,alignment:.leading)
    }
    var body:some View{
        Detail {
            VStack(spacing:0){
                HStack(spacing:0){
                    VStack(alignment:.leading,spacing:8){
                        StatusText(r.autoStatus,r.good ? .green:.orange)
                        Text(r.headline).font(.system(size:30,weight:.bold,design:.rounded)).lineLimit(1).minimumScaleFactor(0.75)
                        Text(!r.exit.isEmpty ? "出口节点  ·  "+r.exitName : r.device=="—" ? "连接网络后将自动识别环境" : r.isOffice ? "通过办公室网关上网" : "通过当地网络上网").font(.system(size:13)).foregroundStyle(.secondary).lineLimit(2)
                        HStack(spacing:9){
                            Button {s.page = .mode} label:{Label(s.readOnly ? "网络模式" : s.last.paused ? "已暂停" : s.settings.mode.title,systemImage:s.settings.mode.symbol).fontWeight(.medium).padding(.horizontal,4)}
                                .buttonStyle(.glass).controlSize(.regular)
                            Button{ s.pause() }label:{ Image(systemName:r.paused ? "play.fill":"pause.fill").frame(width:16,height:16) }
                                .buttonStyle(.glass).buttonBorderShape(.circle).help(r.paused ? "恢复自动切换":"暂停自动切换")
                                .accessibilityLabel(r.paused ? "恢复自动切换":"暂停自动切换")
                                .disabled(s.readOnly || !r.running || s.busy)
                        }.padding(.top,7)
                    }.frame(maxWidth:.infinity,alignment:.leading).padding(.leading,24)
                    Color.clear.frame(minWidth:224,maxWidth:303)
                }.frame(height:187).background(HeroArt())
                Divider().opacity(0.5)
                HStack(spacing:0){
                    stat("当前网关",r.gateway,"wifi.router")
                    Divider().frame(height:33)
                    stat("Tailscale IP",r.tsIP,"point.3.connected.trianglepath.dotted")
                    Divider().frame(height:33)
                    stat("国内 IPv4 网段",r.total==0 ? "—":r.total.formatted(),"list.bullet.rectangle")
                }.padding(.vertical,16)
            }.background(Color.pane).clipShape(RoundedRectangle(cornerRadius:23,style:.continuous))
                .overlay(RoundedRectangle(cornerRadius:23,style:.continuous).stroke(Color.hair,lineWidth:0.7))
            BoxGroup("连接路径") {
                Button{s.page = .office}label:{
                    Item("办公室网关",s.readOnly ? "未绑定" : s.selectedNode?.name ?? s.settings.exitIP,"building.2.fill",.blue){
                        Arrow(text:s.selectedNode?.path ?? "未找到节点")
                    }.contentShape(Rectangle())
                }.buttonStyle(.plain)
                Line()
                Button{s.page = .lan}label:{
                    Item("内网访问",s.readOnly ? "未绑定" : s.settings.officeCIDR,"externaldrive.connected.to.line.below.fill",.teal){
                        Arrow(text:r.isOffice && r.subnet==r.device ? "局域网直连":r.subnet.hasPrefix("utun") && s.settings.lanEnabled && s.selectedNode?.offers.contains(s.settings.officeCIDR)==true ? "经隧道":"检查路由")
                    }.contentShape(Rectangle())
                }.buttonStyle(.plain)
                Line()
                Button{s.page = .rules}label:{
                    Item("国内分流",r.managed>0 ? "\(r.managed) 条路由生效":"当前网卡  ·  \(r.branch)","arrow.left.arrow.right",.indigo){
                        Arrow(text:r.split ? "本地直连":r.isOffice ? "办公室处理":r.worker ? "未启用":"组件未运行")
                    }.contentShape(Rectangle())
                }.buttonStyle(.plain)
            }
            BoxGroup("后台服务") {
                HStack(spacing:18) {
                    StatusText(r.running ? "自动切换服务运行中":"自动切换服务未运行",r.running ? .green:.orange)
                    StatusText(r.worker ? "路由服务运行中":"路由服务未运行",r.worker ? .green:.orange)
                    Spacer()
                    Button("管理…"){s.page = .settings}
                }.padding(.horizontal,17).frame(minHeight:54)
            }
            if s.readOnly || !r.running || !r.worker {Integration()}
        }
    }
}
