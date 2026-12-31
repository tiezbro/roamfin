import Foundation
import SwiftUI

// Isolated, synthetic office screenshot. No observed network or routing claims.
@main struct DesktopPreview: App {
    @StateObject var store=Store()
    var body:some Scene{
        Window("Roamfin Preview",id:ProcessInfo.processInfo.arguments.contains("--compact") ? "preview-compact":"preview"){
            Dashboard().environmentObject(store).onAppear{
                let args=ProcessInfo.processInfo.arguments
                if args.contains("--generic"){populateGenericPreview(store)}else{populatePreview(store)}
                if args.contains("--logs") || args.contains("--logs-empty"){
                    store.page = .logs
                    if args.contains("--logs"){
                        store.logRows=RuntimeLogCatalog.rows([
                            .agent:"2027/01/01 07:20:00 已检查网络状态\n2027/01/01 07:20:15 已确认出口可用",
                            .installation:"2027/01/01 07:18:00 安装候选验证通过\n签名、组件和本机身份校验完成",
                            .worker:"2027/01/01 07:21:00 已核验签名规则\n2027/01/01 07:21:12 当前路由观察正常"
                        ])
                    }
                }
            }
            .preferredColorScheme(ProcessInfo.processInfo.arguments.contains("--dark") ? .dark : nil)
        }.defaultSize(width:ProcessInfo.processInfo.arguments.contains("--compact") ? 875:991,height:ProcessInfo.processInfo.arguments.contains("--compact") ? 646:745).windowToolbarStyle(.unified)
    }

}
