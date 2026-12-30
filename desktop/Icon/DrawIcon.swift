import AppKit
import ImageIO
import UniformTypeIdentifiers

// Clip the paper artwork to the same continuous macOS outline at every size.
func tile() -> CGPath {
    let path = CGMutablePath()
    path.move(to: CGPoint(x:512, y:100))
    for i in 0...3 {
        func q(_ x:CGFloat, _ y:CGFloat) -> CGPoint {
            switch i {
            case 0: return CGPoint(x:x,y:y)
            case 1: return CGPoint(x:1024-y,y:x)
            case 2: return CGPoint(x:1024-x,y:1024-y)
            default: return CGPoint(x:y,y:1024-x)
            }
        }
        path.addLine(to:q(634,100))
        path.addCurve(to:q(862,162),control1:q(754,100),control2:q(813,113))
        path.addCurve(to:q(924,390),control1:q(911,211),control2:q(924,270))
        path.addLine(to:q(924,512))
    }
    path.closeSubpath()
    return path
}

let target=URL(fileURLWithPath:CommandLine.arguments[1],isDirectory:true)
let paper=URL(fileURLWithPath:"Roamfin.png")
guard let src=CGImageSourceCreateWithURL(paper as CFURL,nil),
      let artwork=CGImageSourceCreateImageAtIndex(src,0,nil),
      artwork.width==1254 && artwork.height==1254 else { fatalError("Expected the original Roamfin paper artwork") }

func writePNG(_ file:URL, _ size:Int, _ draw:(CGContext)->Void) {
    let ctx=CGContext(data:nil,width:size,height:size,bitsPerComponent:8,bytesPerRow:0,
                      space:CGColorSpace(name:CGColorSpace.sRGB)!,bitmapInfo:CGImageAlphaInfo.premultipliedLast.rawValue)!
    let scale=CGFloat(size)/1024
    ctx.scaleBy(x:scale,y:scale)
    ctx.interpolationQuality = .high
    draw(ctx)
    let dest=CGImageDestinationCreateWithURL(file as CFURL,UTType.png.identifier as CFString,1,nil)!
    CGImageDestinationAddImage(dest,ctx.makeImage()!,nil)
    precondition(CGImageDestinationFinalize(dest))
}
for points in [16,32,128,256,512] {
    for density in [1,2] {
        let size=points*density
        let name="icon_\(points)x\(points)"+(density==2 ? "@2x":"")+".png"
        writePNG(target.appendingPathComponent(name),size) { ctx in
            let base=tile()
            ctx.saveGState()
            ctx.setShadow(offset:CGSize(width:0,height:-0.011*CGFloat(size)),blur:0.021*CGFloat(size),
                          color:CGColor(gray:0,alpha:0.23))
            ctx.addPath(base)
            ctx.setFillColor(CGColor(red:1,green:0.964,blue:0.914,alpha:1))
            ctx.fillPath()
            ctx.restoreGState()
            ctx.addPath(base)
            ctx.clip()
            ctx.draw(artwork,in:CGRect(x:6,y:0,width:1024,height:1024))
            ctx.addPath(base)
            ctx.setLineWidth(4)
            ctx.setStrokeColor(CGColor(gray:0.35,alpha:0.16))
            ctx.strokePath()
        }
    }
}
// A separate monochrome template keeps the fin and its wake legible at menu bar scale.
writePNG(target.deletingLastPathComponent().appendingPathComponent("Menu.png"),128) { ctx in
    ctx.translateBy(x:0,y:1024)
    ctx.scaleBy(x:1,y:-1)
    func p(_ x:CGFloat,_ y:CGFloat)->CGPoint { CGPoint(x:x,y:y) }
    ctx.move(to:p(18,792))
    ctx.addCurve(to:p(919,102),control1:p(223,442),control2:p(614,90))
    ctx.addCurve(to:p(994,754),control1:p(635,373),control2:p(664,754))
    ctx.addCurve(to:p(18,792),control1:p(619,863),control2:p(505,350))
    ctx.closePath()
    ctx.move(to:p(110,785))
    ctx.addCurve(to:p(880,833),control1:p(385,610),control2:p(603,875))
    ctx.addCurve(to:p(110,785),control1:p(559,998),control2:p(419,731))
    ctx.closePath()
    ctx.setFillColor(CGColor(gray:0,alpha:1))
    ctx.fillPath()
}
