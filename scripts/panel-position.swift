// Checks that the menu bar panel is below the menu bar and inside the screen. Prints "top bottom" in points from the top of the screen.
import AppKit

let windows = (CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? [])
    .filter { $0[kCGWindowOwnerName as String] as? String == "NetGuard" }
    .compactMap { ($0[kCGWindowBounds as String] as? NSDictionary).flatMap { CGRect(dictionaryRepresentation: $0) } }
guard let screen = NSScreen.main, let panel = windows.first(where: { $0.height > 200 }) else { print("no panel"); exit(1) }
let menuBar = screen.frame.maxY - screen.visibleFrame.maxY
print(Int(panel.minY), Int(panel.maxY), "menu bar", Int(menuBar), "screen", Int(screen.frame.width), Int(screen.frame.height), "x", Int(panel.minX), Int(panel.maxX))
exit(panel.minY >= menuBar && panel.maxY <= screen.frame.height && panel.minX >= 0 && panel.maxX <= screen.frame.width ? 0 : 1)
