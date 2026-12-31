// Generates the dashboard's Pingfence artwork in Resources/stack/branding/dashboard/assets.
// The mark is redrawn as vector geometry measured from scripts/assets/pingfence-logo.png, always on a white tile;
// the wordmark is converted to outlines so it renders the same everywhere.
// Usage: swift make_brand_assets.swift <bold-font-file> <out-dir>
import AppKit
import CoreText

let args = CommandLine.arguments
let out = URL(fileURLWithPath: args[2])
let green = "#B5E51D", ink = "#14210A"
let font: CTFont = {
    let d = (CTFontManagerCreateFontDescriptorsFromURL(URL(fileURLWithPath: args[1]) as CFURL) as! [CTFontDescriptor])[0]
    return CTFontCreateWithFontDescriptor(d, 100, nil)
}()

/// Logo shapes in the 497×497 source space (visible bounds x 9…483, y 33.5…471.5).
func shapes(_ fill: String) -> String {
    """
    <g fill="\(fill)"><path d="M9 196.5A125 131 0 0 1 259 196.5Z"/><rect x="278" y="33.5" width="204.5" height="168" rx="32"/><path d="M9 227H483A237 244.5 0 0 1 9 227Z"/></g>
    """
}
/// Logo centered in a square of `size` at (x, y), filling `fill` of its width.
func mark(_ x: Double, _ y: Double, _ size: Double, fill: Double = 0.64, tile: Bool = true, color: String = green) -> String {
    let s = size * fill / 474
    let tx = x + size / 2 - 246 * s, ty = y + size / 2 - 252.5 * s
    let bg = tile ? "<rect x=\"\(f(x))\" y=\"\(f(y))\" width=\"\(f(size))\" height=\"\(f(size))\" rx=\"\(f(size * 0.22))\" fill=\"#FFFFFF\"/>" : ""
    return bg + "<g transform=\"translate(\(f(tx)) \(f(ty))) scale(\(String(format: "%.5f", s)))\">\(shapes(color))</g>"
}
func f(_ v: Double) -> String { String(format: "%.2f", v) }

/// "Pingfence XDR" as an outline path with the given cap height; returns the path and its width.
func wordmark(x: Double, midY: Double, cap: Double, color: String) -> (svg: String, width: Double) {
    let line = CTLineCreateWithAttributedString(NSAttributedString(string: "Pingfence XDR", attributes: [.font: font]))
    let s = cap / Double(CTFontGetCapHeight(font)), base = midY + cap / 2
    var d = "", pen = 0.0
    for run in CTLineGetGlyphRuns(line) as! [CTRun] {
        for i in 0..<CTRunGetGlyphCount(run) {
            var g = CGGlyph(), p = CGPoint(), adv = CGSize()
            CTRunGetGlyphs(run, CFRange(location: i, length: 1), &g)
            CTRunGetPositions(run, CFRange(location: i, length: 1), &p)
            CTRunGetAdvances(run, CFRange(location: i, length: 1), &adv)
            pen = max(pen, Double(p.x + adv.width))
            CTFontCreatePathForGlyph(font, g, nil)?.applyWithBlock { e in
                func q(_ n: Int) -> String {
                    let c = e.pointee.points[n]
                    return "\(f(x + Double(c.x + p.x) * s)) \(f(base - Double(c.y) * s))"
                }
                switch e.pointee.type {
                case .moveToPoint: d += "M\(q(0))"
                case .addLineToPoint: d += "L\(q(0))"
                case .addQuadCurveToPoint: d += "Q\(q(0)) \(q(1))"
                case .addCurveToPoint: d += "C\(q(0)) \(q(1)) \(q(2))"
                default: d += "Z"
                }
            }
        }
    }
    return ("<path fill=\"\(color)\" d=\"\(d)\"/>", pen * s)
}

func svg(_ w: Double, _ h: Double, _ body: String) -> String {
    "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"\(f(w))\" height=\"\(f(h))\" viewBox=\"0 0 \(f(w)) \(f(h))\">\(body)</svg>\n"
}
func write(_ name: String, _ s: String) { try! s.write(to: out.appendingPathComponent(name), atomically: true, encoding: .utf8) }

/// Mark plus wordmark, centered in a w×h canvas.
func lockup(_ w: Double, _ h: Double, size: Double, color: String, extra: String = "") -> String {
    let cap = size * 0.36, gap = size * 0.26
    let probe = wordmark(x: 0, midY: 0, cap: cap, color: color).width
    let x = (w - size - gap - probe) / 2
    precondition(x >= 0, "artwork is wider than its \(w)×\(h) canvas")
    return svg(w, h, extra + mark(x, (h - size) / 2, size) + wordmark(x: x + size + gap, midY: h / 2, cap: cap, color: color).svg)
}

func png(_ name: String, _ w: Int, _ h: Int, _ source: String) {
    let img = NSImage(data: Data(source.utf8))!
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: w, pixelsHigh: h, bitsPerSample: 8, samplesPerPixel: 4,
                               hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    NSGraphicsContext.current!.imageInterpolation = .high
    img.draw(in: NSRect(x: 0, y: 0, width: w, height: h))
    NSGraphicsContext.restoreGraphicsState()
    try! rep.representation(using: .png, properties: [:])!.write(to: out.appendingPathComponent(name))
}

try! FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)

// Square mark, and mark + name for light and dark surfaces.
let tile = svg(64, 64, mark(0, 0, 64))
write("mark.svg", tile)
write("lockup-on-light.svg", lockup(305, 72.7, size: 60, color: ink))
write("lockup-on-dark.svg", lockup(305, 72.7, size: 60, color: "#FFFFFF"))
write("login-logo.svg", lockup(870, 300, size: 165, color: "#FFFFFF"))
let pulse = "<style>svg{animation:p 1.6s ease-in-out infinite}@keyframes p{50%{opacity:.45}}</style>"
write("spinner-on-light.svg", lockup(1024, 200, size: 170, color: ink, extra: pulse))
write("spinner-on-dark.svg", lockup(1024, 200, size: 170, color: "#FFFFFF", extra: pulse))
write("mark-mono.svg", svg(64, 64, mark(0, 0, 64, fill: 0.95, tile: false, color: "#000000")))

// Login background: dark green field with large, faint logo shapes.
write("login-bg.svg", """
<svg xmlns="http://www.w3.org/2000/svg" width="1119" height="539" viewBox="0 0 1119 539" preserveAspectRatio="xMidYMid slice">\
<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#1B2A10"/><stop offset="1" stop-color="#0B1206"/></linearGradient></defs>\
<rect width="1119" height="539" fill="url(#g)"/>\
<g opacity=".09" transform="translate(700 90) scale(1.15)">\(shapes(green))</g>\
<g opacity=".05" transform="translate(-170 -120) scale(.95)">\(shapes(green))</g></svg>

""")

// Raster favicons, tiles and the PDF report logo.
for (name, s) in [("favicon-16x16", 16), ("favicon-32x32", 32), ("apple-touch-icon", 180), ("android-chrome-192x192", 192),
                  ("android-chrome-512x512", 512), ("mstile-70x70", 70), ("mstile-144x144", 144), ("mstile-150x150", 150), ("mstile-310x310", 310)] {
    let small = s <= 32                                  // small icons: larger logo so it stays readable
    png(name + ".png", s, s, svg(64, 64, mark(0, 0, 64, fill: small ? 0.82 : 0.64)))
}
png("mstile-310x150.png", 310, 150, svg(310, 150, mark(80, 0, 150)))
png("logo_reports.png", 369 * 2, 74 * 2, lockup(369, 74, size: 70, color: ink))

// favicon.ico holding the 16 and 32 px PNGs.
let icons = [16, 32].map { ($0, try! Data(contentsOf: out.appendingPathComponent("favicon-\($0)x\($0).png"))) }
var ico = Data([0, 0, 1, 0, UInt8(icons.count), 0]), offset = 6 + 16 * icons.count
func le(_ v: Int, _ n: Int) -> [UInt8] { (0..<n).map { UInt8((v >> (8 * $0)) & 0xFF) } }
for (s, d) in icons { ico += [UInt8(s), UInt8(s), 0, 0] + le(1, 2) + le(32, 2) + le(d.count, 4) + le(offset, 4); offset += d.count }
for (_, d) in icons { ico += d }
try! ico.write(to: out.appendingPathComponent("favicon.ico"))
