#!/bin/bash
# Prints pictures into the log of a test run, for reviewers who cannot open its artifacts.
#
#   scripts/print-shots.sh FOLDER
for file in "$1"/*.png; do
    sips -s format jpeg -s formatOptions 80 "$file" --out /tmp/shot.jpg >/dev/null || continue
    echo "SHOT $(basename "$file") $(base64 -i /tmp/shot.jpg | tr -d '\n')"
done
