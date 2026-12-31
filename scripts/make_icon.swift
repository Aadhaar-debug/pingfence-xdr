// Renders the 1024x1024 app icon: white macOS-style tile with the logo centered on it.
// Transparent margins around the logo are ignored, so it is centered by its visible shape.
// Usage: swift make_icon.swift <logo.png> <out.png>
import AppKit

let a = CommandLine.arguments
let source = NSBitmapImageRep(data: try! Data(contentsOf: URL(fileURLWithPath: a[1])))!

// Bounds of the visible (non-transparent) pixels, y down.
var minX = source.pixelsWide, minY = source.pixelsHigh, maxX = -1, maxY = -1
for y in 0..<source.pixelsHigh {
    for x in 0..<source.pixelsWide where source.colorAt(x: x, y: y)!.alphaComponent > 0.1 {
        minX = min(minX, x); maxX = max(maxX, x)
        minY = min(minY, y); maxY = max(maxY, y)
    }
}
precondition(maxX >= 0, "logo is fully transparent")
let logo = source.cgImage!.cropping(to: CGRect(x: minX, y: minY, width: maxX - minX + 1, height: maxY - minY + 1))!

let size: CGFloat = 1024
let tileInset: CGFloat = 100                       // Apple icon grid: 824pt tile on a 1024 canvas
let tile = CGRect(x: tileInset, y: tileInset, width: size - 2 * tileInset, height: size - 2 * tileInset)
let scale = tile.width * 0.64 / CGFloat(max(logo.width, logo.height))
let w = CGFloat(logo.width) * scale, h = CGFloat(logo.height) * scale

let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size), pixelsHigh: Int(size), bitsPerSample: 8,
                           samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                           bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.saveGraphicsState()
let context = NSGraphicsContext(bitmapImageRep: rep)!
NSGraphicsContext.current = context
context.shouldAntialias = true

// Tile with a soft drop shadow, like system icons.
let tilePath = NSBezierPath(roundedRect: tile, xRadius: 185, yRadius: 185)
NSGraphicsContext.saveGraphicsState()
let shadow = NSShadow()
shadow.shadowColor = NSColor.black.withAlphaComponent(0.28)
shadow.shadowOffset = NSSize(width: 0, height: -12)
shadow.shadowBlurRadius = 24
shadow.set()
NSColor.white.setFill()
tilePath.fill()
NSGraphicsContext.restoreGraphicsState()
NSColor.black.withAlphaComponent(0.08).setStroke()
tilePath.lineWidth = 2
tilePath.stroke()

context.cgContext.interpolationQuality = .high
context.cgContext.draw(logo, in: CGRect(x: tile.midX - w / 2, y: tile.midY - h / 2, width: w, height: h))

NSGraphicsContext.restoreGraphicsState()
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: a[2]))
