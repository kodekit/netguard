#!/usr/bin/env python3
"""Prints the important part of the newest NetGuard crash reports."""
import glob, json, os
for path in sorted(glob.glob(os.path.expanduser("~/Library/Logs/DiagnosticReports/NetGuard*.ips")))[-3:]:
    text = open(path).read()
    report = json.loads(text[text.index("\n"):])
    print("==", os.path.basename(path), report.get("exception"), report.get("termination", {}).get("indicator"), report.get("asi"))
    images = report["usedImages"]
    thread = report["threads"][report["faultingThread"]]
    print("queue:", thread.get("queue"), thread.get("name"))
    for frame in thread["frames"][:45]:
        print("  ", images[frame["imageIndex"]].get("name"), frame.get("symbol"), frame.get("symbolLocation"), hex(frame["imageOffset"]))
