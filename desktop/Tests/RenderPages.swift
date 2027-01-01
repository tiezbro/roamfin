import AppKit
import SwiftUI

// Render only synthetic data in a hidden window. No app activation,
// clicks, real network reads, background process or route operations.
@main struct RenderPages {
    private struct Frame {
        let page:Page, height:CGFloat, mode:NetMode, dark:Bool, manualLocation:String?
        init(_ page:Page,_ height:CGFloat,_ mode:NetMode = .direct,dark:Bool=false,manual:String?=nil) {
            self.page=page;self.height=height;self.mode=mode;self.dark=dark;manualLocation=manual
        }
    }

    @MainActor static func main() throws {
        let app=NSApplication.shared
        app.setActivationPolicy(.prohibited)
        let arguments=CommandLine.arguments
        let modes=arguments.last=="--modes"
        guard arguments.count==(modes ? 3:2) else{throw Notice("output directory required")}
        let output=URL(fileURLWithPath:arguments[1],isDirectory:true)
        try FileManager.default.createDirectory(at:output,withIntermediateDirectories:false)
        let pages:[Page]=[.overview]+Page.network+Page.tools+Page.management
        // Preserve the original overview frames and exercise every card at
        // both window sizes and appearances, including no confirmed selection.
        let runs:[Frame]=modes ? [
            Frame(.overview,646),Frame(.mode,646),
            Frame(.overview,745,.split,dark:true),Frame(.mode,745,.split,dark:true),
            Frame(.overview,646,.full,dark:true),Frame(.mode,646,.full,dark:true),
            Frame(.overview,646,.full,manual:"away"),Frame(.overview,745,.full,dark:true,manual:"away"),
            Frame(.overview,646,.full,manual:"waiting"),
            Frame(.mode,745,.direct,dark:true),Frame(.mode,646,.split),Frame(.mode,745,.full),
            Frame(.mode,646,.full,manual:"away"),Frame(.mode,745,.full,dark:true,manual:"waiting"),
            Frame(.mode,646,.full,manual:"pending")
        ]:pages.map{Frame($0,745)}+[Frame(.create,1750),Frame(.tests,1150),Frame(.rules,1100)]
        for (index,entry) in runs.enumerated(){
            let page=entry.page,height=entry.height,dark=entry.dark
            let width:CGFloat=height==646 ? 875:991
            let store=Store()
            let manual=entry.manualLocation != nil
            populateGenericPreview(store,mode:entry.mode,manualLocation:entry.manualLocation)
            if modes {
                precondition(store.last.actualMode==(manual ? nil:entry.mode))
                if !manual {precondition(store.last.overviewTitle==entry.mode.title)}
                if page == .mode {
                    if manual {
                        let model=ModePresentation(reading:store.last)
                        let flag=entry.manualLocation=="pending" ? "--cancel-takeover":"--takeover"
                        let request=try model.request(.split)
                        precondition(request.contains(flag) && !request.contains("--resume"))
                    }
                    for hover in [nil]+ModePresentation.cards.map(Optional.some) {
                        let model=ModePresentation(reading:store.last,hover:hover)
                        precondition(model.actual==(manual ? nil:entry.mode) && model.rows.count==5)
                    }
                }
            }
            store.page=page
            var samples=[PathSample]()
            if modes && page == .overview,let plan=ProbePlan(store.last,epoch:store.networkEpoch) {
                for target in plan.targets {
                    let ip=target.isRouter ? plan.router:target == .baidu ? "1.1.1.8":"8.8.8.8"
                    let device=target.isRouter ? plan.routerInterface:plan.publicInterface(ip)
                    guard let device else{throw Notice("Synthetic target has no verified path")}
                    samples.append(PathSample(plan:plan,target:target,ip:ip,interface:device,
                        at:Date(),milliseconds:target.isRouter ? 8:target == .baidu ? 42:116))
                }
            }
            if manual && page == .overview {
                let waiting=entry.manualLocation=="waiting"
                precondition(samples.count==(waiting ? 0:2))
                precondition(store.last.overviewTitle==(waiting ? "网络模式待确认":"智能分流未生效"))
            }
            let suite="io.github.roamfin.fixture."+UUID().uuidString
            let settings=UserDefaults(suiteName:suite)!
            settings.set(modes && index>=4,forKey:"reduceMotion")
            defer {settings.removePersistentDomain(forName:suite)}
            let view=NSHostingView(rootView:Dashboard().environmentObject(store)
                .environment(\.colorScheme,dark ? .dark:.light)
                .environment(\.topologyFixture,samples)
                .defaultAppStorage(settings)
                .background(dark ? Color(white:0.12):Color(white:0.95))
                .frame(width:width,height:height))
            let window=NSWindow(contentRect:NSRect(x:0,y:0,width:width,height:height),styleMask:[.titled,.closable],backing:.buffered,defer:false)
            window.isReleasedWhenClosed=false
            window.toolbarStyle = .unified
            window.toolbar=NSToolbar(identifier:"fixture")
            window.contentView=view
            view.frame=NSRect(x:0,y:0,width:width,height:height)
            view.layoutSubtreeIfNeeded()
            RunLoop.main.run(until:Date().addingTimeInterval(0.2))
            view.layoutSubtreeIfNeeded()
            if modes && page == .overview {
                let items=window.toolbar?.items ?? []
                guard let gap=items.lastIndex(where:{$0.itemIdentifier == .space}),gap>0,gap+2<items.count,
                      !items[gap-1].isBordered,items[gap-1].view != nil,
                      items[gap+1].isBordered,items[gap+2].label=="网络诊断" else{
                    throw Notice("Expected independent service indicators before refresh and diagnostics")
                }
            }
            guard let rep=view.bitmapImageRepForCachingDisplay(in:view.bounds) else{throw Notice("render unavailable")}
            view.cacheDisplay(in:view.bounds,to:rep)
            guard let png=rep.representation(using:.png,properties:[:]) else{throw Notice("PNG unavailable")}
            try png.write(to:output.appendingPathComponent(String(format:"%02d",index+1)+".png"),options:.withoutOverwriting)
            window.close()
        }
        print("Rendered \(runs.count) synthetic native page frames")
    }
}
