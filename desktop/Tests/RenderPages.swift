import AppKit
import SwiftUI

// Render only synthetic data in a hidden window. No app activation,
// clicks, real network reads, background process or route operations.
@main struct RenderPages {
    @MainActor static func main() throws {
        let app=NSApplication.shared
        app.setActivationPolicy(.prohibited)
        let arguments=CommandLine.arguments
        guard arguments.count==2 else{throw Notice("output directory required")}
        let output=URL(fileURLWithPath:arguments[1],isDirectory:true)
        try FileManager.default.createDirectory(at:output,withIntermediateDirectories:false)
        let pages:[Page]=[.overview]+Page.network+Page.tools+Page.management
        let runs=pages.map{($0,745.0)}+[(Page.create,1750.0),(Page.tests,1150.0),(Page.rules,1100.0)]
        for (index,entry) in runs.enumerated(){
            let (page,height)=entry
            let store=Store()
            populateGenericPreview(store)
            store.page=page
            let view=NSHostingView(rootView:Dashboard().environmentObject(store).frame(width:991,height:height))
            let window=NSWindow(contentRect:NSRect(x:0,y:0,width:991,height:height),styleMask:[.titled,.closable],backing:.buffered,defer:false)
            window.isReleasedWhenClosed=false
            window.contentView=view
            view.frame=NSRect(x:0,y:0,width:991,height:height)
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
