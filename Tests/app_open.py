"""Plays the open NetGuard app: holds its lock (see AppPresence.swift) until standard input ends.

    python3 Tests/app_open.py DATA_FOLDER
"""
import fcntl, os, sys, time

folder = sys.argv[1]
lock = open(os.path.join(folder, "app.lock"), "a+")
fcntl.flock(lock, fcntl.LOCK_SH)
new = os.path.join(folder, "opened.json.new")
with open(new, "w") as file: file.write(str(time.time()))
os.replace(new, os.path.join(folder, "opened.json"))
print("open", flush=True)
sys.stdin.read()
