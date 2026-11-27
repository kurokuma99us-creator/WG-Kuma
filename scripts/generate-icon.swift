#!/usr/bin/env swift
import AppKit
import CoreGraphics
import Foundation

// Renders a minimalist line-art cute bear head ("Kuma") macOS app icon into an .iconset directory.
// Original procedural CoreGraphics vector artwork — zero external assets.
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
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)

    // 1. Warm Ivory-Cream macOS Squircle Background (high contrast on both Light & Dark Dock)
    let margin = s * 0.08
    let rect = CGRect(x: margin, y: margin, width: s - margin * 2, height: s - margin * 2)
    let radius = rect.width * 0.225
    let bgPath = CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)

    ctx.saveGState()
    ctx.addPath(bgPath)
    ctx.clip()

    let bgColors = [
        CGColor(srgbRed: 0.945, green: 0.910, blue: 0.865, alpha: 1.0), // soft warm latte cream bottom
        CGColor(srgbRed: 0.988, green: 0.976, blue: 0.955, alpha: 1.0)  // bright ivory top
    ] as CFArray
    let gradient = CGGradient(colorsSpace: colorSpace, colors: bgColors, locations: [0.0, 1.0])!
    ctx.drawLinearGradient(
        gradient,
        start: CGPoint(x: rect.midX, y: rect.minY),
        end: CGPoint(x: rect.midX, y: rect.maxY),
        options: []
    )
    ctx.restoreGState()

    // Subtle crisp inner highlight & hairline outer border
    let innerRect = rect.insetBy(dx: max(1, s * 0.010), dy: max(1, s * 0.010))
    let innerPath = CGPath(roundedRect: innerRect, cornerWidth: max(1, radius - s * 0.010), cornerHeight: max(1, radius - s * 0.010), transform: nil)
    ctx.addPath(innerPath)
    ctx.setStrokeColor(CGColor(srgbRed: 1.0, green: 1.0, blue: 1.0, alpha: 0.72))
    ctx.setLineWidth(max(1, s * 0.012))
    ctx.strokePath()

    ctx.addPath(bgPath)
    ctx.setStrokeColor(CGColor(srgbRed: 0.22, green: 0.17, blue: 0.15, alpha: 0.14))
    ctx.setLineWidth(max(1, s * 0.010))
    ctx.strokePath()

    // Palette for minimalist line-art bear
    let inkColor = CGColor(srgbRed: 0.185, green: 0.148, blue: 0.132, alpha: 1.0)   // warm dark espresso ink
    let fillWhite = CGColor(srgbRed: 1.0, green: 0.994, blue: 0.984, alpha: 1.0)    // clean soft milk-white fill
    let earInnerColor = CGColor(srgbRed: 0.935, green: 0.840, blue: 0.775, alpha: 1.0) // soft warm biscuit tint
    let blushColor = CGColor(srgbRed: 0.955, green: 0.595, blue: 0.545, alpha: 0.42)   // gentle rosy cheek blush
    let snoutTint = CGColor(srgbRed: 0.968, green: 0.935, blue: 0.898, alpha: 1.0)     // subtle warm muzzle

    let mainStroke = max(1.6, s * 0.040)
    let detailStroke = max(1.3, s * 0.028)

    // 2. Round Bear Ears (drawn behind head so head silhouette cleanly overlaps ear bases)
    let earR = s * 0.116
    let leftEarCenter = CGPoint(x: s * 0.300, y: s * 0.680)
    let rightEarCenter = CGPoint(x: s * 0.700, y: s * 0.680)

    for center in [leftEarCenter, rightEarCenter] {
        let earRect = CGRect(x: center.x - earR, y: center.y - earR, width: earR * 2, height: earR * 2)
        ctx.setFillColor(fillWhite)
        ctx.fillEllipse(in: earRect)

        // Inner ear soft biscuit circle
        let innerR = earR * 0.54
        let innerRect = CGRect(x: center.x - innerR, y: center.y - innerR, width: innerR * 2, height: innerR * 2)
        ctx.setFillColor(earInnerColor)
        ctx.fillEllipse(in: innerRect)

        ctx.setStrokeColor(inkColor)
        ctx.setLineWidth(mainStroke)
        ctx.strokeEllipse(in: earRect)
    }

    // 3. Cute Plump Round Bear Head Silhouette (chubby cheeks, soft continuous monoline)
    let head = CGMutablePath()
    head.move(to: CGPoint(x: s * 0.500, y: s * 0.725))
    // Top-right crown to plump right cheek
    head.addCurve(
        to: CGPoint(x: s * 0.768, y: s * 0.455),
        control1: CGPoint(x: s * 0.675, y: s * 0.725),
        control2: CGPoint(x: s * 0.768, y: s * 0.605)
    )
    // Right cheek to soft rounded chin
    head.addCurve(
        to: CGPoint(x: s * 0.500, y: s * 0.245),
        control1: CGPoint(x: s * 0.768, y: s * 0.315),
        control2: CGPoint(x: s * 0.660, y: s * 0.245)
    )
    // Chin to plump left cheek
    head.addCurve(
        to: CGPoint(x: s * 0.232, y: s * 0.455),
        control1: CGPoint(x: s * 0.340, y: s * 0.245),
        control2: CGPoint(x: s * 0.232, y: s * 0.315)
    )
    // Left cheek back to top crown
    head.addCurve(
        to: CGPoint(x: s * 0.500, y: s * 0.725),
        control1: CGPoint(x: s * 0.232, y: s * 0.605),
        control2: CGPoint(x: s * 0.325, y: s * 0.725)
    )
    head.closeSubpath()

    ctx.addPath(head)
    ctx.setFillColor(fillWhite)
    ctx.fillPath()

    // 4. Subtle Soft Snout Oval (center-lower face)
    let snoutW = s * 0.225
    let snoutH = s * 0.155
    let snoutRect = CGRect(x: s * 0.500 - snoutW / 2, y: s * 0.388 - snoutH / 2, width: snoutW, height: snoutH)
    ctx.setFillColor(snoutTint)
    ctx.fillEllipse(in: snoutRect)

    // 5. Rosy Cheek Blushes
    let blushW = s * 0.100
    let blushH = s * 0.058
    ctx.setFillColor(blushColor)
    ctx.fillEllipse(in: CGRect(x: s * 0.312 - blushW / 2, y: s * 0.402 - blushH / 2, width: blushW, height: blushH))
    ctx.fillEllipse(in: CGRect(x: s * 0.688 - blushW / 2, y: s * 0.402 - blushH / 2, width: blushW, height: blushH))

    // 6. Crisp Head Monoline Outline
    ctx.addPath(head)
    ctx.setStrokeColor(inkColor)
    ctx.setLineWidth(mainStroke)
    ctx.strokePath()

    // 7. Expressive Cute Wide-Set Eyes with Tiny Specular Catchlights
    let eyeR = max(1.2, s * 0.034)
    let leftEye = CGPoint(x: s * 0.372, y: s * 0.492)
    let rightEye = CGPoint(x: s * 0.628, y: s * 0.492)

    for eye in [leftEye, rightEye] {
        ctx.setFillColor(inkColor)
        ctx.fillEllipse(in: CGRect(x: eye.x - eyeR, y: eye.y - eyeR, width: eyeR * 2, height: eyeR * 2))
        if pixels >= 64 {
            let glintR = eyeR * 0.30
            ctx.setFillColor(CGColor(srgbRed: 1, green: 1, blue: 1, alpha: 0.92))
            ctx.fillEllipse(in: CGRect(
                x: eye.x - eyeR * 0.32 - glintR,
                y: eye.y + eyeR * 0.30 - glintR,
                width: glintR * 2,
                height: glintR * 2
            ))
        }
    }

    // 8. Cute Rounded Button Nose
    let noseW = s * 0.072
    let noseH = s * 0.048
    let noseRect = CGRect(x: s * 0.500 - noseW / 2, y: s * 0.426 - noseH / 2, width: noseW, height: noseH)
    let nosePath = CGPath(roundedRect: noseRect, cornerWidth: noseH * 0.48, cornerHeight: noseH * 0.48, transform: nil)
    ctx.addPath(nosePath)
    ctx.setFillColor(inkColor)
    ctx.fillPath()

    // 9. Minimalist Happy Bear Smile (:3 twin-arc monoline)
    ctx.setStrokeColor(inkColor)
    ctx.setLineWidth(detailStroke)

    // Short vertical stem under nose
    ctx.beginPath()
    ctx.move(to: CGPoint(x: s * 0.500, y: s * 0.408))
    ctx.addLine(to: CGPoint(x: s * 0.500, y: s * 0.374))
    ctx.strokePath()

    // Left smile arc
    ctx.beginPath()
    ctx.move(to: CGPoint(x: s * 0.500, y: s * 0.374))
    ctx.addCurve(
        to: CGPoint(x: s * 0.430, y: s * 0.366),
        control1: CGPoint(x: s * 0.488, y: s * 0.340),
        control2: CGPoint(x: s * 0.446, y: s * 0.342)
    )
    ctx.strokePath()

    // Right smile arc
    ctx.beginPath()
    ctx.move(to: CGPoint(x: s * 0.500, y: s * 0.374))
    ctx.addCurve(
        to: CGPoint(x: s * 0.570, y: s * 0.366),
        control1: CGPoint(x: s * 0.512, y: s * 0.340),
        control2: CGPoint(x: s * 0.554, y: s * 0.342)
    )
    ctx.strokePath()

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
