import AppKit
import Testing

@testable import touchy

@MainActor
@Suite("Ink artwork")
struct TwinIconTests {
    @Test func menuBarAnimation() throws {
        let frames = TwinIcon.frames
        #expect(frames.count == 45)
        #expect(Double(frames.count) * TwinIcon.frameInterval == 1.8)
        let first = try #require(frames.first)
        #expect(frames.allSatisfy { $0.size == NSSize(width: 20, height: 20) && $0.isTemplate })
        #expect(first.tiffRepresentation == frames.last?.tiffRepresentation)
        #expect(frames.contains { $0.tiffRepresentation != first.tiffRepresentation })
    }

    @Test func promptArtwork() throws {
        #expect(TwinIcon.prompt.isTemplate)
        let image = try #require(TwinIcon.prompt.cgImage(forProposedRect: nil, context: nil, hints: nil))
        #expect(image.width == 92)
        #expect(image.height == 92)
        let bitmap = NSBitmapImageRep(cgImage: image)
        #expect(bitmap.colorAt(x: 46, y: 5)?.alphaComponent == 0)
        #expect(bitmap.colorAt(x: 46, y: 10)?.alphaComponent ?? 0 > 0.5)
    }

    @Test func appBundleIcon() throws {
        let iconURL = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Resources/AppIcon.icns")
        let icon = try #require(NSImage(contentsOf: iconURL))
        let rep = try #require(
            icon.representations.compactMap { $0 as? NSBitmapImageRep }
                .first { $0.pixelsWide == 1024 && $0.pixelsHigh == 1024 }
        )
        #expect(rep.colorAt(x: 10, y: 10)?.alphaComponent == 0)
        #expect(rep.colorAt(x: 400, y: 400)?.alphaComponent == 1)
    }
}
