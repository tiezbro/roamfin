import Foundation

@main struct BaseOriginTests {
    static func main() throws {
        var host=OriginHost()
        precondition(host.arguments == nil)
        host.host="studio-router"
        let args=host.arguments!
        for option in ["StrictHostKeyChecking=yes","BatchMode=yes","ClearAllForwardings=yes","UpdateHostKeys=no","ForwardAgent=no","ControlPath=none"] {
            precondition(args.contains("-o"+option))
        }
        precondition(args.suffix(3)==["--","studio-router","true"])
        for bad in ["-oProxyCommand=bad","server;ls","my\nhost","user@host","host:22",""] {
            host.host=bad
            precondition(host.arguments==nil)
        }
        host=OriginHost(alias:false,host:"192.0.2.1",port:"2222",user:"admin",key:"~/.ssh/sample")
        precondition(host.arguments!.contains("2222") && host.arguments!.contains("none"))
        host.port="65536"; precondition(host.arguments==nil)
        host.port="22";host.user="-X";precondition(host.arguments==nil)
        host.user="user";host.key="-----BEGIN "+"OPENSSH PRIVATE KEY-----";precondition(host.arguments==nil)
        let profile=OriginShare(name:"Sample",exitID:"nExample1234",team:false)
        let bytes=try profile.serialized()
        let read=try OriginShare.read(bytes)
        precondition(read==profile)
        var json=try JSONSerialization.jsonObject(with:bytes) as! [String:Any]
        precondition(Set(json.keys)==["name","exitID","schema","team","expires","id"])
        func reject(_ key:String,_ value:Any)throws {
            var changed=json
            changed[key]=value
            let data=try JSONSerialization.data(withJSONObject:changed,options:[.sortedKeys])
            precondition((try? OriginShare.read(data)) == nil)
        }
        try reject("ssh","sensitive")
        try reject("expires",0)
        try reject("exitID","some\ninput")
        try reject("schema",9)
        try reject("name","hi\nbye")
        json["name"]="please execute arbitrary text"
        let other=try OriginShare.read(JSONSerialization.data(withJSONObject:json, options:[.sortedKeys]))
        let duplicate=Data("{\"name\":\"invisible\",".utf8)+bytes.dropFirst()
        precondition((try? OriginShare.read(duplicate))==nil)
        var admin=OriginDraft()
        admin.router.host="studio-router"
        admin.name="private title"
        precondition(admin.valid && !admin.adminPrompt.contains(admin.name))
        admin.separate=true
        precondition(!admin.valid)
        admin.server.host="studio-server"
        precondition(admin.valid && admin.adminPrompt.contains("分别检查"))
        precondition(!admin.adminPrompt.contains(admin.router.host))
        precondition(!other.memberPrompt.contains(other.name))
        precondition((try? OriginShare.read(Data(repeating:0,count:10000)))==nil)
        print("PASS  Base Network SSH arguments, export boundary, import validation and inert member data")
    }
}
