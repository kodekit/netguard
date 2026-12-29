// Saves pictures of the windows that belong to NetGuard. usage: window-shot FILE.png
import AppKit

let path = CommandLine.arguments[1]
func netGuardWindows() -> [(Int, CGFloat)] {
    let info = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? []
    return info.filter { $0[kCGWindowOwnerName as String] as? String == "NetGuard" }.compactMap { window in
        guard let number = window[kCGWindowNumber as String] as? Int,
              let bounds = window[kCGWindowBounds as String] as? [String: CGFloat], let height = bounds["Height"], height > 200 else { return nil }
        return (number, height)
    }
}

var windows = netGuardWindows()
for _ in 0..<20 where windows.isEmpty {
    sleep(1)
    windows = netGuardWindows()
}
guard !windows.isEmpty else { print("no window"); exit(1) }
for (index, window) in windows.enumerated() {
    let file = index == 0 ? path : path.replacingOccurrences(of: ".png", with: "-\(index).png")
    let process = try Process.run(URL(fileURLWithPath: "/usr/sbin/screencapture"), arguments: ["-x", "-o", "-l\(window.0)", file])
    process.waitUntilExit()
}
exit(FileManager.default.fileExists(atPath: path) ? 0 : 1)
