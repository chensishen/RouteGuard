#!/usr/bin/env swift
import AppKit
import Foundation

guard CommandLine.arguments.count >= 2 else {
    fputs("Usage: generate-icon.swift <output-icns-path>\n", stderr)
    exit(1)
}

let outputICNSPath = CommandLine.arguments[1]
let outputURL = URL(fileURLWithPath: outputICNSPath)
let fm = FileManager.default

let tempDir = fm.temporaryDirectory.appendingPathComponent("routeguard-icon-\(UUID().uuidString)", isDirectory: true)
let iconsetURL = tempDir.appendingPathComponent("AppIcon.iconset", isDirectory: true)

try fm.createDirectory(at: iconsetURL, withIntermediateDirectories: true)
defer { try? fm.removeItem(at: tempDir) }

func renderIcon(pixelSize: Int) -> Data? {
    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: pixelSize,
        pixelsHigh: pixelSize,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    ) else {
        return nil
    }
    rep.size = NSSize(width: pixelSize, height: pixelSize)

    NSGraphicsContext.saveGraphicsState()
    guard let ctx = NSGraphicsContext(bitmapImageRep: rep) else {
        NSGraphicsContext.restoreGraphicsState()
        return nil
    }
    NSGraphicsContext.current = ctx
    let cg = ctx.cgContext

    let s = CGFloat(pixelSize)
    let inset = s * 0.06
    let bgRect = CGRect(x: inset, y: inset, width: s - inset * 2, height: s - inset * 2)
    let cornerRadius = bgRect.width * 0.225
    let bgPath = CGPath(roundedRect: bgRect, cornerWidth: cornerRadius, cornerHeight: cornerRadius, transform: nil)

    // Deep slate-teal gradient background
    cg.saveGState()
    cg.addPath(bgPath)
    cg.clip()

    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let colors = [
        NSColor(calibratedRed: 0.07, green: 0.14, blue: 0.24, alpha: 1.0).cgColor,
        NSColor(calibratedRed: 0.04, green: 0.34, blue: 0.38, alpha: 1.0).cgColor
    ] as CFArray
    if let gradient = CGGradient(colorsSpace: colorSpace, colors: colors, locations: [0.0, 1.0]) {
        cg.drawLinearGradient(
            gradient,
            start: CGPoint(x: bgRect.minX, y: bgRect.maxY),
            end: CGPoint(x: bgRect.maxX, y: bgRect.minY),
            options: []
        )
    }
    cg.restoreGState()

    // Subtle inner border
    cg.saveGState()
    cg.addPath(bgPath)
    cg.setStrokeColor(NSColor.white.withAlphaComponent(0.18).cgColor)
    cg.setLineWidth(max(1.0, s * 0.015))
    cg.strokePath()
    cg.restoreGState()

    // Shield silhouette
    let shieldPath = CGMutablePath()
    let cx = s * 0.5
    let topY = s * 0.78
    let shoulderY = s * 0.70
    let midY = s * 0.48
    let bottomY = s * 0.20
    let halfW = s * 0.27

    shieldPath.move(to: CGPoint(x: cx, y: topY))
    shieldPath.addLine(to: CGPoint(x: cx + halfW, y: shoulderY))
    shieldPath.addCurve(
        to: CGPoint(x: cx, y: bottomY),
        control1: CGPoint(x: cx + halfW, y: midY),
        control2: CGPoint(x: cx + halfW * 0.45, y: bottomY + s * 0.06)
    )
    shieldPath.addCurve(
        to: CGPoint(x: cx - halfW, y: shoulderY),
        control1: CGPoint(x: cx - halfW * 0.45, y: bottomY + s * 0.06),
        control2: CGPoint(x: cx - halfW, y: midY)
    )
    shieldPath.closeSubpath()

    cg.saveGState()
    cg.addPath(shieldPath)
    cg.setFillColor(NSColor(calibratedRed: 0.14, green: 0.80, blue: 0.70, alpha: 0.24).cgColor)
    cg.fillPath()

    cg.addPath(shieldPath)
    cg.setStrokeColor(NSColor(calibratedRed: 0.30, green: 0.92, blue: 0.80, alpha: 0.95).cgColor)
    cg.setLineWidth(max(1.5, s * 0.042))
    cg.setLineJoin(.round)
    cg.strokePath()
    cg.restoreGState()

    // Route lock/check line inside shield
    let routePath = CGMutablePath()
    routePath.move(to: CGPoint(x: s * 0.37, y: s * 0.49))
    routePath.addLine(to: CGPoint(x: s * 0.46, y: s * 0.40))
    routePath.addLine(to: CGPoint(x: s * 0.64, y: s * 0.59))

    cg.saveGState()
    cg.addPath(routePath)
    cg.setStrokeColor(NSColor.white.withAlphaComponent(0.96).cgColor)
    cg.setLineWidth(max(1.5, s * 0.055))
    cg.setLineCap(.round)
    cg.setLineJoin(.round)
    cg.strokePath()
    cg.restoreGState()

    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])
}

let specs: [(name: String, px: Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024)
]

for spec in specs {
    guard let png = renderIcon(pixelSize: spec.px) else {
        fputs("Failed to render \(spec.name)\n", stderr)
        exit(1)
    }
    try png.write(to: iconsetURL.appendingPathComponent(spec.name))
}

try fm.createDirectory(at: outputURL.deletingLastPathComponent(), withIntermediateDirectories: true)
if fm.fileExists(atPath: outputURL.path) {
    try fm.removeItem(at: outputURL)
}

let iconutil = Process()
iconutil.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
iconutil.arguments = ["-c", "icns", iconsetURL.path, "-o", outputURL.path]
try iconutil.run()
iconutil.waitUntilExit()
guard iconutil.terminationStatus == 0 else {
    fputs("iconutil exited with \(iconutil.terminationStatus)\n", stderr)
    exit(iconutil.terminationStatus)
}
