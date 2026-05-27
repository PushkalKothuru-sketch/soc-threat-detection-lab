#!/bin/bash

# AI-Powered SOC Threat Detection Lab Startup Script
# Designed for macOS Environment

# Colors for logging
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${CYAN}=============================================================${NC}"
echo -e "${CYAN}     APEX SOC: AI-Powered Threat Detection Lab Console       ${NC}"
echo -e "${CYAN}=============================================================${NC}"

# Exit handler to kill background servers on script exit (Ctrl+C)
cleanup() {
    echo -e "\n${YELLOW}[*] Shutting down APEX SOC servers...${NC}"
    if [ -n "$BACKEND_PID" ]; then
        kill "$BACKEND_PID" 2>/dev/null
    fi
    if [ -n "$FRONTEND_PID" ]; then
        kill "$FRONTEND_PID" 2>/dev/null
    fi
    echo -e "${GREEN}[+] Done. Secure logging out. Goodbye!${NC}"
    exit 0
}
trap cleanup SIGINT SIGTERM EXIT

# 1. Verify python3 availability
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}[error] Python 3 is required but not installed. Exiting.${NC}"
    exit 1
fi

# Get current script directory
DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
cd "$DIR"

# 2. Check and initialize Python virtual environment
if [ ! -d "venv" ]; then
    echo -e "${CYAN}[*] Creating Python virtual environment (venv)...${NC}"
    python3 -m venv venv
fi

# Activate virtual environment
source venv/bin/activate

# 3. Install required packages
echo -e "${CYAN}[*] Installing Python dependencies...${NC}"
pip install --upgrade pip
pip install -r backend/requirements.txt

# 4. Seed database
echo -e "${CYAN}[*] Initializing & Seeding SQLite database...${NC}"
python3 backend/seeder.py

# 5. Start Backend FastAPI Server
echo -e "${CYAN}[*] Starting FastAPI Backend on http://127.0.0.1:8000...${NC}"
python3 -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 > backend.log 2>&1 &
BACKEND_PID=$!

# Give backend a second to bind
sleep 1.5

# Double check if backend is running
if ! kill -0 "$BACKEND_PID" 2>/dev/null; then
    echo -e "${RED}[error] Failed to start backend server. Inspect backend.log for details.${NC}"
    exit 1
fi
echo -e "${GREEN}[+] Backend API is running. (PID: $BACKEND_PID)${NC}"

# 6. Start Frontend Web Server (python simple HTTP server)
echo -e "${CYAN}[*] Starting Frontend Server on http://127.0.0.1:8080...${NC}"
python3 -m http.server 8080 --directory frontend > frontend.log 2>&1 &
FRONTEND_PID=$!

# Give frontend a second to start
sleep 1

# Double check if frontend is running
if ! kill -0 "$FRONTEND_PID" 2>/dev/null; then
    echo -e "${RED}[error] Failed to start frontend server. Inspect frontend.log for details.${NC}"
    exit 1
fi
echo -e "${GREEN}[+] Frontend UI is running. (PID: $FRONTEND_PID)${NC}"

echo -e "\n${GREEN}============================================================="
echo -e "                 SOC MONITORING PLATFORM READY"
echo -e "=============================================================${NC}"
echo -e "Frontend URL:  ${CYAN}http://localhost:8080${NC}"
echo -e "Backend Docs:  ${CYAN}http://localhost:8000/docs${NC}"
echo -e "Database Path: ${CYAN}backend/soc_lab.db${NC}"
echo -e "============================================================="
echo -e "${YELLOW}Press [Ctrl+C] to stop both servers and exit.${NC}"

# Launch default browser in macOS
open "http://localhost:8080"

# Keep script running to trap Ctrl+C
while true; do
    sleep 1
done
