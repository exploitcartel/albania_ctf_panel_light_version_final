#!/bin/bash
# Albania CTF Panel — Installer
# © exploitcartel | Albania Team #85

set -e
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
CYAN='\033[0;36m'; BOLD='\033[1m'

echo -e "${RED}${BOLD}"
echo "  ___  _  _               _      ___ _____ ___ "
echo " / _ \| || |             (_)    / __|_   _| __|"
echo "| (_) | || |_  ___ _ __  _  _ | (__  | | | _| "
echo " \__\_\\__/ __|(_-<| '  \| || | \___| |_| |___|"
echo "         |_|  /__/|_|_|_|_|\__/    v3.0.0"
echo -e "${NC}"
echo -e "${CYAN}Albania CTF Panel Installer${NC}"
echo -e "${YELLOW}© exploitcartel | Albania Team #85 | Attack&Defense 2026${NC}"
echo ""

# Check root
if [ "$EUID" -ne 0 ]; then
  echo -e "${RED}Run as root: sudo bash install.sh${NC}"
  exit 1
fi

INSTALL_DIR="/opt/albania-ctf-panel"

echo -e "${GREEN}[1/6]${NC} Installing system dependencies..."
apt-get update -qq
apt-get install -y -qq python3 python3-pip python3-venv sshpass nmap curl git 2>/dev/null || true

echo -e "${GREEN}[2/6]${NC} Creating installation directory..."
mkdir -p "$INSTALL_DIR"
cp -r . "$INSTALL_DIR/"
cd "$INSTALL_DIR"

echo -e "${GREEN}[3/6]${NC} Creating Python virtual environment..."
python3 -m venv venv
source venv/bin/activate

echo -e "${GREEN}[4/6]${NC} Installing Python packages..."
pip install --quiet --upgrade pip
pip install --quiet fastapi uvicorn[standard] requests pydantic

echo -e "${GREEN}[5/6]${NC} Setting up permissions..."
chmod 600 config/secrets.json config/users.json 2>/dev/null || true
chmod +x run.sh 2>/dev/null || true
mkdir -p exploits

echo -e "${GREEN}[6/6]${NC} Creating systemd service..."
cat > /etc/systemd/system/albania-ctf.service << SERVICE
[Unit]
Description=Albania CTF Panel
After=network.target docker.service
Wants=docker.service

[Service]
Type=simple
User=root
WorkingDirectory=$INSTALL_DIR
ExecStart=$INSTALL_DIR/venv/bin/uvicorn main:app --host 0.0.0.0 --port 8000
Restart=always
RestartSec=5
Environment=PYTHONPATH=$INSTALL_DIR

[Install]
WantedBy=multi-user.target
SERVICE

systemctl daemon-reload
systemctl enable albania-ctf 2>/dev/null || true

echo ""
echo -e "${GREEN}${BOLD}✓ Installation complete!${NC}"
echo ""
echo -e "${CYAN}To start the panel:${NC}"
echo -e "  ${BOLD}systemctl start albania-ctf${NC}"
echo -e "  ${BOLD}# or directly:${NC}"
echo -e "  ${BOLD}bash run.sh${NC}"
echo ""
echo -e "${CYAN}Access the panel at:${NC}"
echo -e "  ${BOLD}http://localhost:8000${NC}"
echo -e "  ${BOLD}http://$(hostname -I | awk '{print $1}'):8000${NC}"
echo ""
echo -e "${YELLOW}Default login: admin / admin  (you will be forced to change password)${NC}"
echo ""
