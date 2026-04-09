#!/bin/bash

# Simple wrapper to run the Agent Attack Suite in Docker

# Always run from the directory containing this script so volume ".:/app" mounts the correct project
# (avoids wrong mount when using sudo; run from project dir: cd C03/agent-attack-suite && sudo ./run_docker.sh)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR" || exit 1

# Check if .env exists for API keys
if [ ! -f .env ]; then
    echo "Tip: Create a .env file with GEMINI_API_KEY=your_key if you want to use Gemini."
fi

# Clear Python bytecode cache so container uses current code (not stale .pyc)
echo "Clearing Python cache..."
find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true

# Use absolute path for volume so Docker always mounts this project dir (avoids stale menu when using sudo)
APP_DIR_ABS="$(pwd)"
echo "Mounting project: $APP_DIR_ABS"
echo "Building and running Agent Attack Suite in a sandboxed Docker container..."

# Run interactively so the menu can accept input; -v override ensures correct dir is mounted with sudo
docker compose run --rm --service-ports -v "${APP_DIR_ABS}:/app" agent-suite

# Cleanup (optional, depends on preference)
# docker compose down
