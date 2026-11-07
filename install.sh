#!/bin/bash
set -e

echo "=== PiLink Server Installer ==="

PILINK_USER=$(whoami)
PILINK_HOME=$(getent passwd "$PILINK_USER" | cut -d: -f6)
PILINK_DIR="$PILINK_HOME/.pilink"

echo "Installing for user: $PILINK_USER ($PILINK_HOME)"

# Install system deps
sudo apt-get update -qq
sudo apt-get install -y python3 python3-pip python3-venv bluetooth bluez rfkill

# Create venv + install Python deps
mkdir -p "$PILINK_DIR"
python3 -m venv "$PILINK_DIR/venv"
"$PILINK_DIR/venv/bin/pip" install --upgrade pip
"$PILINK_DIR/venv/bin/pip" install -r "$(dirname "$0")/requirements.txt"

# Copy server and agent
cp "$(dirname "$0")/pilink-server.py" "$PILINK_DIR/pilink-server.py"
cp "$(dirname "$0")/pilink-agent.py"  "$PILINK_DIR/pilink-agent.py"
chmod +x "$PILINK_DIR/pilink-server.py" "$PILINK_DIR/pilink-agent.py"

# Install pilink-server.service
sudo tee /etc/systemd/system/pilink-server.service > /dev/null << SERVICE
[Unit]
Description=PiLink TCP Server
After=network.target network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=notify
WatchdogSec=60
NotifyAccess=main
User=$PILINK_USER
ExecStart=$PILINK_DIR/venv/bin/python3 -u $PILINK_DIR/pilink-server.py
Restart=always
RestartSec=3
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
SERVICE

# Install pilink-agent.service
sudo tee /etc/systemd/system/pilink-agent.service > /dev/null << SERVICE
[Unit]
Description=PiLink Self-Healing Agent
After=network.target pilink-server.service

[Service]
Type=simple
User=$PILINK_USER
ExecStart=$PILINK_DIR/venv/bin/python3 -u $PILINK_DIR/pilink-agent.py
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
SERVICE

# Install pilink-doctor: script root-owned outside the user-writable ~/.pilink
# (it runs as root), config dir root-owned, unit from the repo template.
sudo install -d -m 0755 -o root -g root /usr/local/lib/pilink /etc/pilink
sudo install -m 0644 -o root -g root "$(dirname "$0")/pilink-doctor.py" /usr/local/lib/pilink/pilink-doctor.py
DOCTOR_UNIT_TMP=$(mktemp)
sed "s|@PILINK_DIR@|$PILINK_DIR|g" "$(dirname "$0")/pilink-doctor.service" > "$DOCTOR_UNIT_TMP"
sudo install -m 0644 -o root -g root "$DOCTOR_UNIT_TMP" /etc/systemd/system/pilink-doctor.service
rm -f "$DOCTOR_UNIT_TMP"

# Hardware permissions: the sysfs LED group + udev rule, and the single root
# helper behind the Ethernet port LEDs. Kept in its own script so an install
# that predates it can repair itself without re-running the whole installer.
# Run BEFORE the service starts -- systemd resolves supplementary groups at
# unit start, so starting first would leave the server without the new group
# until something restarted it.
cp "$(dirname "$0")/fix-permissions.sh" "$PILINK_DIR/fix-permissions.sh"
# The IP address helper; fix-permissions.sh installs it root-owned from here.
cp "$(dirname "$0")/pilink-network.py" "$PILINK_DIR/pilink-network.py" 2>/dev/null || true
chmod +x "$PILINK_DIR/fix-permissions.sh"
sudo bash "$PILINK_DIR/fix-permissions.sh" "$PILINK_USER"

sudo systemctl daemon-reload
sudo systemctl enable pilink-server pilink-agent pilink-doctor
sudo systemctl start pilink-server pilink-agent pilink-doctor
# start is a no-op on a running unit; restart so a re-run picks up the new doctor script
sudo systemctl restart pilink-doctor

echo ""
echo "✓ PiLink server + agent + doctor installed and started!"
echo "  Check status: sudo systemctl status pilink-server pilink-agent"
echo "  View logs:    sudo journalctl -u pilink-server -u pilink-agent -f"
