#!/bin/bash
# Simple helper: copy Plug Key onto a USB and show the next command.
# Usage: ./install_to_usb.sh /media/your-usb
set -e
DEST="${1:-}"
if [ -z "$DEST" ] || [ ! -d "$DEST" ]; then
  echo "Usage: $0 /path/to/usb/mount"
  exit 1
fi
cp plugkey.py requirements.txt "$DEST/"
echo "Copied plugkey.py and requirements.txt to $DEST"
echo ""
echo "Next on this machine:"
echo "  pip install -r \"$DEST/requirements.txt\""
echo "  python3 \"$DEST/plugkey.py\" init --path \"$DEST\" --password \"your-master\""
echo "  python3 \"$DEST/plugkey.py\" watch --path \"$DEST\""
