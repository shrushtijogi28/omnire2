#!/usr/bin/env bash
set -euo pipefail

# OmniRE One-Command Hackathon Demo Launcher (macOS / Linux)
# Starts FastAPI backend without --reload (:8000) and Vite production preview (:4173).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$ROOT_DIR/backend"
VENV_DIR="$BACKEND_DIR/.venv"
BACKEND_PID=""

cleanup() {
  echo ""
  echo "Stopping OmniRE demo servers..."
  if [[ -n "$BACKEND_PID" ]] && kill -0 "$BACKEND_PID" 2>/dev/null; then
    kill "$BACKEND_PID" 2>/dev/null || true
    wait "$BACKEND_PID" 2>/dev/null || true
  fi
  echo "Stopped."
}
trap cleanup EXIT INT TERM

echo "=== OmniRE Live Demo Launcher ==="

# 1. Check prerequisites
for cmd in python3 node npm; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: '$cmd' is not installed or not on PATH."
    exit 1
  fi
done

# 2. Ensure .env exists with local API URL
if [[ ! -f "$ROOT_DIR/.env" ]]; then
  echo "Creating .env from .env.example..."
  cp "$ROOT_DIR/.env.example" "$ROOT_DIR/.env"
fi

if ! grep -q '^VITE_API_BASE_URL=http' "$ROOT_DIR/.env"; then
  echo "WARNING: VITE_API_BASE_URL is not set to an http(s) URL in .env."
  echo "Expected: VITE_API_BASE_URL=http://localhost:8000"
fi

# 3. Prepare Python virtual environment & dependencies
if [[ ! -d "$VENV_DIR" ]]; then
  echo "Creating Python virtual environment at backend/.venv..."
  python3 -m venv "$VENV_DIR"
fi

# shellcheck disable=SC1091
source "$VENV_DIR/bin/activate"

if ! python -c "import fastapi, uvicorn, multipart, yara, pefile, elftools, capstone, unicorn" >/dev/null 2>&1; then
  echo "Installing Python backend dependencies..."
  pip install -r "$BACKEND_DIR/requirements.txt"
fi

# 4. Install frontend dependencies if missing & build production bundle
if [[ ! -d "$ROOT_DIR/node_modules" ]]; then
  echo "Installing frontend dependencies..."
  (cd "$ROOT_DIR" && npm ci)
fi

echo "Building production frontend bundle (stable mode, no dev HMR)..."
(cd "$ROOT_DIR" && npm run build)

# 5. Start FastAPI backend without --reload
echo "Starting FastAPI backend on http://localhost:8000 ..."
(
  cd "$BACKEND_DIR"
  exec "$VENV_DIR/bin/uvicorn" app.main:app --host 127.0.0.1 --port 8000
) &
BACKEND_PID=$!

# 6. Wait for backend health check
echo "Waiting for backend health check..."
HEALTHY=0
for _ in $(seq 1 30); do
  if python -c "import urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=2); assert r.status == 200" >/dev/null 2>&1; then
    HEALTHY=1
    break
  fi
  sleep 0.5
done

if [[ "$HEALTHY" -ne 1 ]]; then
  echo "ERROR: Backend failed to respond at http://localhost:8000/api/v1/health"
  exit 1
fi

echo "Backend healthy: http://localhost:8000/api/v1/health"
python -c "import urllib.request, json; d=json.loads(urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health').read()); print('Engines:', {k: v.get('active') for k, v in d['engines'].items()})"

# 7. Launch production preview on port 4173 (CORS-allowed by backend/app/main.py)
echo ""
echo "============================================"
echo "  OmniRE Demo Ready!"
echo "  Frontend: http://localhost:4173/"
echo "  Backend : http://localhost:8000/docs"
echo "  Press Ctrl+C to stop both servers."
echo "============================================"
echo ""

cd "$ROOT_DIR"
exec npm run preview -- --host 127.0.0.1 --port 4173 --strictPort
