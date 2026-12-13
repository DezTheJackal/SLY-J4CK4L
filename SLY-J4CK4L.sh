#!/bin/sh
# One-click launcher (Linux/macOS): ./SLY-J4CK4L.sh [--auto|--gui|--stop]
cd "$(dirname "$0")" && exec python3 sly_j4ck4l.py "${@:---gui}"
