#!/bin/bash
set -e

echo "Setting up Credential Leak Scanner..."

if ! command -v python3 &>/dev/null; then
    echo "Error: Python 3 is required."
    exit 1
fi

python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip -q
pip install -r requirements.txt -q

echo ""
echo "Setup complete. Activate with: source venv/bin/activate"
echo ""
echo "Usage examples:"
echo "  python scanner.py local /path/to/project"
echo "  python scanner.py github owner/repo --token YOUR_TOKEN"
echo "  python scanner.py s3 my-bucket --profile myprofile"
echo "  python scanner.py all --path . --repo owner/repo --bucket my-bucket"
echo ""
echo "Optional: copy .env.example to .env and add your tokens there."
