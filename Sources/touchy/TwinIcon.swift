import AppKit
import TouchyCore

private final class TouchyAppBundleFinder {}

@MainActor
enum TwinIcon {
    static let frameInterval: TimeInterval = 1.0 / 25
    static let menuSize = NSSize(width: 20, height: 20)

    private static func loadPNG(_ name: String, from bundle: Bundle) -> NSImage? {
        guard let url = bundle.url(forResource: name, withExtension: "png") else { return nil }
        return NSImage(contentsOf: url)
    }

    private static func image(_ name: String) -> NSImage? {
        if let loaded = loadPNG(name, from: .main) {
            return loaded
        }
        if let appBundle = AppIdentity.enclosingAppBundle(), appBundle != .main,
            let loaded = loadPNG(name, from: appBundle)
        {
            return loaded
        }
        if let resourceBundle = AppIdentity.safeResourceBundle(
            named: "touchy_touchy",
            finderClass: TouchyAppBundleFinder.self
        ) {
            return loadPNG(name, from: resourceBundle)
        }
        return nil
    }

    private static func loadStrip() -> CGImage? {
        image("TwinFrames")?.cgImage(forProposedRect: nil, context: nil, hints: nil)
    }

    private static func cropFrame(_ index: Int, from strip: CGImage) -> NSImage? {
        let side = strip.width
        let rect = CGRect(x: 0, y: index * side, width: side, height: side)
        guard let frame = strip.cropping(to: rect) else { return nil }
        let image = NSImage(cgImage: frame, size: menuSize)
        image.isTemplate = true
        return image
    }

    static let idle: NSImage? = {
        guard let strip = loadStrip(), strip.width > 0, strip.height >= strip.width else { return nil }
        return cropFrame(0, from: strip)
    }()

    static let prompt: NSImage = {
        let size = NSSize(width: 46, height: 46)
        let mark = image("Prompt") ?? idle ?? NSImage(size: size)
        mark.isTemplate = true
        return mark
    }()

    static let frames: [NSImage] = {
        guard let strip = loadStrip(), strip.width > 0 else { return [] }
        let side = strip.width
        let count = strip.height / side
        guard count > 0, let firstImage = idle ?? cropFrame(0, from: strip) else { return [] }

        let frameByteCount = strip.bytesPerRow * side
        let stripData = strip.dataProvider?.data as Data?
        let hasFullData = (stripData?.count ?? 0) >= frameByteCount * count
        let firstSlice = hasFullData ? stripData?.prefix(frameByteCount) : nil

        var result: [NSImage] = [firstImage]
        result.reserveCapacity(count)
        for index in 1..<count {
            if let stripData, let firstSlice {
                let start = index * frameByteCount
                if stripData[start..<(start + frameByteCount)] == firstSlice {
                    result.append(firstImage)
                    continue
                }
            }
            if let frameImage = cropFrame(index, from: strip) {
                result.append(frameImage)
            }
        }
        return result
    }()
}
