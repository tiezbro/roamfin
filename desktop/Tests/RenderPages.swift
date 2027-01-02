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
            if modes && page == .overview,let plan=ProbePlan(store.last,epoch:store.measurementEpoch) {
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
            try capture(view,output,String(format:"%02d",index+1))
            window.close()
        }
        if modes {try topologyTimings();try topologyTimings(newerEvidence:true);try modeInteractions(output)}
        print("Rendered \(runs.count) synthetic native page frames")
    }

    @MainActor private static func bitmap(_ view:NSView) throws -> Data {
        guard let rep=view.bitmapImageRepForCachingDisplay(in:view.bounds) else{throw Notice("render unavailable")}
        view.cacheDisplay(in:view.bounds,to:rep)
        guard let png=rep.representation(using:.png,properties:[:]) else{throw Notice("PNG unavailable")}
        return png
    }
    @MainActor private static func capture(_ view:NSView,_ output:URL,_ name:String) throws {
        try bitmap(view).write(to:output.appendingPathComponent(name+".png"),options:.withoutOverwriting)
    }

    @MainActor private static func topologyTimings(newerEvidence:Bool=false) throws {
        // A state update can arrive after the current animation tick. Freeze the
        // evidence clock ahead of that tick; the live sample is not from the future.
        if newerEvidence {Reading.fixtureTime=Date().addingTimeInterval(30)}
        defer {if newerEvidence {Reading.fixtureTime=nil}}
        let store=Store()
        populateGenericPreview(store,mode:.split)
        guard let plan=ProbePlan(store.last,epoch:store.measurementEpoch) else{throw Notice("Missing split fixture")}
        let bounds=NSRect(x:0,y:0,width:640,height:365)
        let window=NSWindow(contentRect:bounds,styleMask:[.titled],backing:.buffered,defer:false)
        window.isReleasedWhenClosed=false
        defer {window.close()}
        func render(swapped:Bool,ms:Double,age:TimeInterval=0) throws -> Data {
            let values=try [ProbePlan.Target.baidu,.google].map{target in
                let ip=(target == .baidu) != swapped ? "1.1.1.8":"8.8.8.8"
                guard let device=plan.publicInterface(ip) else{throw Notice("Missing public path")}
                return PathSample(plan:plan,target:target,ip:ip,interface:device,at:Reading.evidenceTime.addingTimeInterval(-age),milliseconds:ms)
            }
            let view=NSHostingView(rootView:TopologyView().environmentObject(store)
                .environment(\.topologyFixture,values).frame(width:bounds.width,height:bounds.height))
            window.contentView=view
            view.layoutSubtreeIfNeeded()
            RunLoop.main.run(until:Date().addingTimeInterval(0.1))
            return try bitmap(view)
        }
        guard try render(swapped:true,ms:22)==render(swapped:true,ms:333),
              try render(swapped:false,ms:22) != render(swapped:false,ms:333) else{
            throw Notice(newerEvidence ? "Newer evidence was incorrectly hidden by the animation tick":"Topology timing did not follow the verified split path")
        }
        guard try render(swapped:false,ms:22,age:300)==render(swapped:false,ms:22) else{
            throw Notice("Last measured timing disappeared after time elapsed")
        }
        print(newerEvidence ? "PASS native topology uses current evidence rather than an older animation tick":"PASS  native topology suppresses crossed DNS timings and displays matched paths")
        print("PASS native last latency remains visible after five minutes")
    }

    // A hidden tab stop lets AppKit enter the real card group without activating the app.
    private struct KeyboardFixture:View {
        let registerHover:(NetMode,@escaping (Bool)->Void)->Void
        @FocusState private var start:Bool
        var body:some View {
            VStack(spacing:0) {
                Button("Start"){}.buttonStyle(.plain).focusable().focused($start)
                    .focusEffectDisabled().frame(width:1,height:1).clipped()
                ModePage(registerHover:registerHover)
            }.onAppear{start=true}
        }
    }

    @MainActor private static func modeInteractions(_ output:URL) throws {
        Reading.fixtureTime=Date(timeIntervalSince1970:1_800_000_000)
        defer {Reading.fixtureTime=nil}
        let store=Store()
        let bounds=NSRect(x:0,y:0,width:640,height:575)
        var hover=[NetMode:(Bool)->Void]()
        let view=NSHostingView(rootView:KeyboardFixture{hover[$0]=$1}.environmentObject(store)
            .environment(\.colorScheme,.light).background(Color(white:0.95)).frame(width:bounds.width,height:bounds.height))
        let window=NSWindow(contentRect:bounds,styleMask:[.titled],backing:.buffered,defer:false)
        window.isReleasedWhenClosed=false
        window.contentView=view
        defer {window.close();hover.removeAll()}
        func settle(){
            view.layoutSubtreeIfNeeded()
            RunLoop.main.run(until:Date().addingTimeInterval(0.1))
        }
        func snapshot(_ name:String) throws {
            settle()
            try capture(view,output,name)
        }
        func key(_ code:UInt16,_ character:String) throws {
            guard let event=NSEvent.keyEvent(with:.keyDown,location:.zero,modifierFlags:[],timestamp:1,
                windowNumber:window.windowNumber,context:nil,characters:character,charactersIgnoringModifiers:character,
                isARepeat:false,keyCode:code) else{throw Notice("missing key event")}
            window.sendEvent(event)
            settle()
        }
        populateGenericPreview(store)
        try snapshot("base-direct")
        populateGenericPreview(store,roamingDirect:true)
        precondition(store.last.actualMode == .direct && store.last.link=="外部网络")
        try snapshot("away-direct")
        populateGenericPreview(store,mode:.full,manualLocation:"waiting")
        precondition(store.last.actualMode==nil && ModePresentation(reading:store.last).localScene == .unknown)
        try snapshot("unknown")
        populateGenericPreview(store,mode:.full)
        try snapshot("away-full")
        // ModePage alone has no refresh task. RENDER records confirmed requests in memory.
        store.preview=false
        populateGenericPreview(store,mode:.split)
        try snapshot("away-split")
        // Hidden windows don't receive pointer tracking. Drive the exact callbacks
        // installed on the live cards and compare renders from this window only.
        let initial=try bitmap(view)
        func pointer(_ mode:NetMode,_ inside:Bool) throws -> Data {
            guard let event=hover[mode] else{throw Notice("Missing hover callback for "+mode.title)}
            event(inside)
            settle()
            precondition(store.last.actualMode == .split && store.alert==nil && store.submittedModes.isEmpty)
            return try bitmap(view)
        }
        let direct=try pointer(.direct,true)
        let full=try pointer(.full,true)
        guard direct != initial,full != initial,direct != full,
              try pointer(.direct,false)==full,try pointer(.full,false)==initial,
              try pointer(.split,true) != initial,try pointer(.split,false)==initial else{
            throw Notice("Mode hover failed to preview, preserve a newer preview or restore the active card")
        }
        for card in ModePresentation.cards {
            try key(48,"\t")
            precondition(store.alert==nil && store.submittedModes.isEmpty)
            if card == .full {try snapshot("split-focus-full")}
            try key(36,"\r")
            guard store.alert?.title=="选择「"+card.title+"」？" else{throw Notice("Tab/Return failed at "+card.title+" "+(store.alert?.title ?? "nil"))}
            store.alert=nil
            try key(49," ")
            guard store.alert?.title=="选择「"+card.title+"」？" else{throw Notice("Space failed at "+card.title)}
            store.alert=nil
            precondition(store.last.actualMode == .split && store.submittedModes.isEmpty)
        }
        try key(36,"\r")
        store.alert?.confirmation?.body()
        precondition(store.submittedModes==[["mode","--mode","full","--expected-revision","1"]] && store.last.actualMode == .split)
        print("PASS  6 fixed-time mode frames, hover callbacks and restoration, Tab, Return, Space, cancellation and simulated confirmation")
    }
}
