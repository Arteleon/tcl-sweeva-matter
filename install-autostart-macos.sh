#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -eq 0 ]]; then
  echo "Error: Run this script as your regular user account, not with sudo/root."
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LABEL="com.tcl-sweeva.matter"
PLIST="$HOME/Library/LaunchAgents/${LABEL}.plist"
LOG="$SCRIPT_DIR/sweeva-matter.log"
NODE_BIN="$(command -v node || true)"

if [[ -z "$NODE_BIN" ]]; then
  echo "Error: 'node' not found in PATH. Install Node.js 20+ first."
  exit 1
fi

if [[ ! -f "$SCRIPT_DIR/.env" ]]; then
  echo "Error: $SCRIPT_DIR/.env not found."
  echo "Run 'npm start' once interactively first to save your config and pair with Apple Home."
  exit 1
fi

chmod 600 "$SCRIPT_DIR/.env"
touch "$LOG"
chmod 600 "$LOG"
mkdir -p "$HOME/Library/LaunchAgents"

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${NODE_BIN}</string>
    <string>${SCRIPT_DIR}/server.mjs</string>
  </array>
  <key>WorkingDirectory</key>
  <string>${SCRIPT_DIR}</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>Umask</key>
  <integer>63</integer>
  <key>StandardOutPath</key>
  <string>${LOG}</string>
  <key>StandardErrorPath</key>
  <string>${LOG}</string>
</dict>
</plist>
EOF

chmod 600 "$PLIST"
launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"

echo "Installed and started ${LABEL}!"
echo "View logs:  tail -f \"$LOG\""
echo "Restart:    launchctl kickstart -k gui/\$(id -u)/${LABEL}"
echo "Uninstall:  launchctl bootout gui/\$(id -u) \"$PLIST\" && rm \"$PLIST\""
