#!/usr/bin/env swift
import AppKit
import CoreGraphics
import Foundation

// Renders a crisp native macOS app icon for WG-Kuma into an .iconset directory.
guard CommandLine.arguments.count == 2 else {
    fputs("usage: generate-icon.swift <output.iconset>\n", stderr)
    exit(1)
}

let iconsetURL = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try FileManager.default.createDirectory(at: iconsetURL, withIntermediateDirectories: true)

func renderIcon(pixels: Int) -> Data {
    let s = CGFloat(pixels)
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let ctx = CGContext(
        data: nil,
        width: pixels,
        height: pixels,
        bitsPerComponent: 8,
        bytesPerRow: pixels * 4,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    )!

    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)

    // Rounded macOS app squircle background
    let margin = s * 0.08
    let rect = CGRect(x: margin, y: margin, width: s - margin * 2, height: s - margin * 2)
    let radius = rect.width * 0.225
    let bgPath = CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)

    ctx.saveGState()
    ctx.addPath(bgPath)
    ctx.clip()

    let gradColors = [
        CGColor(srgbRed: 0.06, green: 0.14, blue: 0.24, alpha: 1.0),
        CGColor(srgbRed: 0.08, green: 0.34, blue: 0.44, alpha: 1.0),
        CGColor(srgbRed: 0.10, green: 0.56, blue: 0.52, alpha: 1.0)
    ] as CFArray
    let gradient = CGGradient(colorsSpace: colorSpace, colors: gradColors, locations: [0.0, 0.55, 1.0])!
    ctx.drawLinearGradient(
        gradient,
        start: CGPoint(x: rect.minX, y: rect.minY),
        end: CGPoint(x: rect.maxX, y: rect.maxY),
        options: []
    )
    ctx.restoreGState()

    // Subtle border highlight
    ctx.addPath(bgPath)
    ctx.setStrokeColor(CGColor(srgbRed: 1, green: 1, blue: 1, alpha: 0.18))
    ctx.setLineWidth(max(1, s * 0.014))
    ctx.strokePath()

    // Stylized Bear Ears ("Kuma") behind the shield
    let earR = s * 0.115
    let leftEar = CGRect(x: s * 0.23 - earR, y: s * 0.69 - earR, width: earR * 2, height: earR * 2)
    let rightEar = CGRect(x: s * 0.77 - earR, y: s * 0.69 - earR, width: earR * 2, height: earR * 2)
    ctx.setFillColor(CGColor(srgbRed: 0.94, green: 0.98, blue: 0.98, alpha: 0.95))
    ctx.fillEllipse(in: leftEar)
    ctx.fillEllipse(in: rightEar)

    let innerEarR = earR * 0.52
    ctx.setFillColor(CGColor(srgbRed: 0.09, green: 0.42, blue: 0.46, alpha: 0.95))
    ctx.fillEllipse(in: CGRect(x: s * 0.23 - innerEarR, y: s * 0.69 - innerEarR, width: innerEarR * 2, height: innerEarR * 2))
    ctx.fillEllipse(in: CGRect(x: s * 0.77 - innerEarR, y: s * 0.69 - innerEarR, width: innerEarR * 2, height: innerEarR * 2))

    // Shield body
    let shield = CGMutablePath()
    shield.move(to: CGPoint(x: s * 0.50, y: s * 0.78))
    shield.addCurve(
        to: CGPoint(x: s * 0.77, y: s * 0.66),
        control1: CGPoint(x: s * 0.61, y: s * 0.78),
        control2: CGPoint(x: s * 0.71, y: s * 0.73)
    )
    shield.addCurve(
        to: CGPoint(x: s * 0.50, y: s * 0.20),
        control1: CGPoint(x: s * 0.77, y: s * 0.44),
        control2: CGPoint(x: s * 0.64, y: s * 0.27)
    )
    shield.addCurve(
        to: CGPoint(x: s * 0.23, y: s * 0.66),
        control1: CGPoint(x: s * 0.36, y: s * 0.27),
        control2: CGPoint(x: s * 0.23, y: s * 0.44)
    )
    shield.addCurve(
        to: CGPoint(x: s * 0.50, y: s * 0.78),
        control1: CGPoint(x: s * 0.29, y: s * 0.73),
        control2: CGPoint(x: s * 0.39, y: s * 0.78)
    )
    shield.closeSubpath()

    ctx.setFillColor(CGColor(srgbRed: 0.96, green: 0.99, blue: 1.0, alpha: 0.96))
    ctx.addPath(shield)
    ctx.fillPath()

    // Split-tunnel dual-arrow emblem inside shield
    ctx.setStrokeColor(CGColor(srgbRed: 0.07, green: 0.28, blue: 0.38, alpha: 1.0))
    ctx.setLineWidth(max(2, s * 0.052))
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)

    // Stem + split branches
    ctx.beginPath()
    ctx.move(to: CGPoint(x: s * 0.50, y: s * 0.33))
    ctx.addLine(to: CGPoint(x: s * 0.50, y: s * 0.49))
    ctx.addLine(to: CGPoint(x: s * 0.38, y: s * 0.61))
    ctx.strokePath()

    ctx.beginPath()
    ctx.move(to: CGPoint(x: s * 0.50, y: s * 0.49))
    ctx.addLine(to: CGPoint(x: s * 0.62, y: s * 0.61))
    ctx.strokePath()

    // Left & right nodes
    let dotR = s * 0.045
    ctx.setFillColor(CGColor(srgbRed: 0.09, green: 0.62, blue: 0.46, alpha: 1.0))
    ctx.fillEllipse(in: CGRect(x: s * 0.62 - dotR, y: s * 0.61 - dotR, width: dotR * 2, height: dotR * 2))
    ctx.setFillColor(CGColor(srgbRed: 0.07, green: 0.28, blue: 0.38, alpha: 1.0))
    ctx.fillEllipse(in: CGRect(x: s * 0.38 - dotR, y: s * 0.61 - dotR, width: dotR * 2, height: dotR * 2))

    let cgImage = ctx.makeImage()!
    let rep = NSBitmapImageRep(cgImage: cgImage)
    return rep.representation(using: .png, properties: [:])!
}

let specs: [(String, Int)] = [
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

for (filename, px) in specs {
    let data = renderIcon(pixels: px)
    try data.write(to: iconsetURL.appendingPathComponent(filename))
}
print("Generated iconset at \(iconsetURL.path)")
