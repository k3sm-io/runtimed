// Spike (see hack/spikes/vision-ocr/README.md). Renders a known string into an
// in-memory bitmap and asks Vision to read it back. It reads no input file, so
// it never touches a real document.
//
//   ocrprobe [--only <case>] [--input cg|pb] [--rev N]
//
// Prints one "RESULT case=<name> ... ok=<bool>" line per case and exits 0 only
// when every case that ran read the string back.
import CoreGraphics
import CoreText
import Foundation
import Vision

let want = "HELLO PLAIN TEXT"

func arg(_ key: String) -> String? {
    let a = CommandLine.arguments
    if let i = a.firstIndex(of: key), i + 1 < a.count { return a[i + 1] }
    return nil
}

func render(_ text: String) -> CGImage? {
    let w = 1200, h = 300
    guard let ctx = CGContext(data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: 0,
                              space: CGColorSpaceCreateDeviceRGB(),
                              bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { return nil }
    ctx.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
    ctx.fill(CGRect(x: 0, y: 0, width: w, height: h))
    let font = CTFontCreateWithName("Helvetica" as CFString, 96, nil)
    let attrs: [NSAttributedString.Key: Any] = [
        NSAttributedString.Key(kCTFontAttributeName as String): font,
        NSAttributedString.Key(kCTForegroundColorAttributeName as String): CGColor(red: 0, green: 0, blue: 0, alpha: 1),
    ]
    let line = CTLineCreateWithAttributedString(NSAttributedString(string: text, attributes: attrs))
    ctx.textPosition = CGPoint(x: 60, y: 110)
    CTLineDraw(line, ctx)
    return ctx.makeImage()
}

// A CVPixelBuffer in plain memory, with no IOSurface behind it.
func plainBuffer(_ img: CGImage) -> CVPixelBuffer? {
    var out: CVPixelBuffer?
    guard CVPixelBufferCreate(nil, img.width, img.height, kCVPixelFormatType_32BGRA, nil, &out) == kCVReturnSuccess,
          let pb = out else { return nil }
    CVPixelBufferLockBaseAddress(pb, [])
    defer { CVPixelBufferUnlockBaseAddress(pb, []) }
    guard let ctx = CGContext(data: CVPixelBufferGetBaseAddress(pb), width: img.width, height: img.height,
                              bitsPerComponent: 8, bytesPerRow: CVPixelBufferGetBytesPerRow(pb),
                              space: CGColorSpaceCreateDeviceRGB(),
                              bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue)
    else { return nil }
    ctx.draw(img, in: CGRect(x: 0, y: 0, width: img.width, height: img.height))
    return pb
}

func handler(_ img: CGImage) -> VNImageRequestHandler {
    if arg("--input") == "pb", let pb = plainBuffer(img) {
        return VNImageRequestHandler(cvPixelBuffer: pb, options: [:])
    }
    return VNImageRequestHandler(cgImage: img, options: [:])
}

func run(_ name: String, _ img: CGImage, level: VNRequestTextRecognitionLevel, cpuOnly: Bool) -> Bool {
    let req = VNRecognizeTextRequest()
    req.recognitionLevel = level
    req.usesLanguageCorrection = false
    if let rev = arg("--rev").flatMap({ Int($0) }) { req.revision = rev }
    var devices = "default"
    if cpuOnly {
        let stages = (try? req.supportedComputeStageDevices) ?? [:]
        for (stage, candidates) in stages {
            if let cpu = candidates.first(where: { if case .cpu = $0 { return true } else { return false } }) {
                req.setComputeDevice(cpu, for: stage)
            }
        }
        devices = "cpu(of \(stages.values.map { $0.count }.reduce(0, +)))"
    }
    let t0 = Date()
    var text: [String] = []
    var errText = "none"
    do {
        try handler(img).perform([req])
        text = (req.results ?? []).compactMap { $0.topCandidates(1).first?.string }
    } catch {
        let e = error as NSError
        errText = "\(e.domain)/\(e.code) \(e.localizedDescription)"
    }
    let ok = text.joined(separator: " ").uppercased().contains(want)
    let ms = Int(Date().timeIntervalSince(t0) * 1000)
    print("RESULT case=\(name) input=\(arg("--input") ?? "cg") rev=\(req.revision) devices=\(devices) ok=\(ok) ms=\(ms) text=\(text) err=\(errText)")
    return ok
}

guard let img = render(want) else {
    print("RESULT render=failed")
    exit(3)
}
// Dark pixels tell a blank render (no font) apart from a recognition miss.
if let data = img.dataProvider?.data, let p = CFDataGetBytePtr(data) {
    var dark = 0
    var i = 0
    let n = CFDataGetLength(data)
    while i < n {
        if p[i] < 128 { dark += 1 }
        i += 4
    }
    print("RESULT render=ok darkPixels=\(dark)")
}

let cases: [(String, VNRequestTextRecognitionLevel, Bool)] = [
    ("fast-default", .fast, false),
    ("fast-cpu", .fast, true),
    ("accurate-default", .accurate, false),
    ("accurate-cpu", .accurate, true),
]
var all = true
for (name, level, cpu) in cases {
    if let only = arg("--only"), only != name { continue }
    FileHandle.standardError.write("TRACE ==== case \(name)\n".data(using: .utf8)!)
    if !run(name, img, level: level, cpuOnly: cpu) { all = false }
}
exit(all ? 0 : 1)
