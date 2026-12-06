#!/bin/sh
# huntkit installer for Termux / Linux
set -e
DIR=$(cd "$(dirname "$0")" && pwd)
BIN="${PREFIX:-/usr/local}/bin"

if [ ! -d "$BIN" ]; then
  echo "Cannot find $BIN - set PREFIX or run inside Termux."
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is missing. In Termux run: pkg install python"
  exit 1
fi

cat > "$BIN/huntkit" <<WRAP
#!/bin/sh
PYTHONPATH="$DIR" exec python3 -m huntkit "\$@"
WRAP
chmod 755 "$BIN/huntkit"

echo "Installed: $BIN/huntkit"
echo "Project files: $DIR"
echo
PYTHONPATH="$DIR" python3 -m huntkit --version || true
echo
echo "Next:"
echo "  huntkit init --handle YOUR-HANDLE"
echo "  huntkit scope add example.com --program \"Program name\""
echo "  huntkit run --target example.com"
