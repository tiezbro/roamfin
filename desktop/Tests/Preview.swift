import Foundation
import SwiftUI

// Isolated, synthetic office screenshot. No observed network or routing claims.
@main struct DesktopPreview: App {
    @StateObject var store=Store()
    var body:some Scene{
        Window("Roamfin Preview",id:"preview"){
            Dashboard().environmentObject(store).onAppear{if ProcessInfo.processInfo.arguments.contains("--generic"){populateGenericPreview(store)}else{populatePreview(store)}}
        }.defaultSize(width:991,height:745).windowToolbarStyle(.unified)
    }

}
