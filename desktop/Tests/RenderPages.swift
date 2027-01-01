import AppKit
import SwiftUI

// Render only synthetic data in a hidden window. No app activation,
// clicks, real network reads, background process or route operations.
@main struct RenderPages {
    @MainActor static func main() throws {
        let app=NSApplication.shared
        app.setActivationPolicy(.prohibited)
        let arguments=CommandLine.arguments
        let modes=arguments.last=="--modes"
        guard arguments.count==(modes ? 3:2) else{throw Notice("output directory required")}
        let output=URL(fileURLWithPath:arguments[1],isDirectory:true)
        try FileManager.default.createDirectory(at:output,withIntermediateDirectories:false)
        let pages:[Page]=[.overview]+Page.network+Page.tools+Page.management
        let runs:[(Page,CGFloat)]=modes ? [(.overview,646),(.mode,646),(.overview,745),(.mode,745),(.overview,646),(.mode,646)]:pages.map{($0,745.0)}+[(Page.create,1750.0),(Page.tests,1150.0),(Page.rules,1100.0)]
        for (index,entry) in runs.enumerated(){
            let (page,height)=entry
            let width:CGFloat=height==646 ? 875:991
            let store=Store()
            let actual:NetMode = !modes || index<2 ? .direct:index<4 ? .split:.full
            populateGenericPreview(store,mode:actual)
            if modes {precondition(store.last.actualMode==actual)}
            store.page=page
            let dark=modes && index>=2
            let suite="io.github.roamfin.fixture."+UUID().uuidString
            let settings=UserDefaults(suiteName:suite)!
            settings.set(modes && index>=4,forKey:"reduceMotion")
            defer {settings.removePersistentDomain(forName:suite)}
            let view=NSHostingView(rootView:Dashboard().environmentObject(store)
                .environment(\.colorScheme,dark ? .dark:.light)
                .defaultAppStorage(settings)
                .background(dark ? Color(white:0.12):Color(white:0.95))
                .frame(width:width,height:height))
            let window=NSWindow(contentRect:NSRect(x:0,y:0,width:width,height:height),styleMask:[.titled,.closable],backing:.buffered,defer:false)
            window.isReleasedWhenClosed=false
            window.contentView=view
            view.frame=NSRect(x:0,y:0,width:width,height:height)
            view.layoutSubtreeIfNeeded()
            RunLoop.main.run(until:Date().addingTimeInterval(0.2))
            view.layoutSubtreeIfNeeded()
            guard let rep=view.bitmapImageRepForCachingDisplay(in:view.bounds) else{throw Notice("render unavailable")}
            view.cacheDisplay(in:view.bounds,to:rep)
            guard let png=rep.representation(using:.png,properties:[:]) else{throw Notice("PNG unavailable")}
            try png.write(to:output.appendingPathComponent(String(format:"%02d",index+1)+".png"),options:.withoutOverwriting)
            window.close()
        }
        print("Rendered \(runs.count) synthetic native page frames")
    }
}
