#!/bin/bash
# Albania CTF Panel — Quick Start
# © exploitcartel

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'; BOLD='\033[1m'

cd "$(dirname "$0")"

echo -e "${RED}🦅 Albania CTF Panel v3.0.0${NC}"
echo -e "${CYAN}© exploitcartel | Albania Team #85${NC}"
echo ""

# Create venv if missing
if [ ! -d "venv" ]; then
  echo -e "${YELLOW}Creating virtual environment...${NC}"
  python3 -m venv venv
fi

# Install deps if uvicorn missing
if [ ! -f "venv/bin/uvicorn" ]; then
  echo -e "${YELLOW}Installing dependencies...${NC}"
  venv/bin/pip install -r requirements.txt -q
fi

PORT=${PORT:-8000}
HOST=${HOST:-0.0.0.0}
LOCAL_IP=$(hostname -I 2>/dev/null | awk '{print $1}' || echo "localhost")

echo -e "${GREEN}✓ Starting panel...${NC}"
echo -e "${CYAN}  → http://localhost:${PORT}${NC}"
echo -e "${CYAN}  → http://${LOCAL_IP}:${PORT}${NC}"
echo -e "${YELLOW}  Login: admin / admin${NC}"
echo -e "${YELLOW}  Press Ctrl+C to stop${NC}"
echo ""

export PYTHONPATH="$(pwd)"
exec venv/bin/uvicorn main:app --host "$HOST" --port "$PORT" --reload
