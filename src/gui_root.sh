#!/bin/bash
export DISPLAY="$1"
export XAUTHORITY="$2"
export WAYLAND_DISPLAY="$3"
export XDG_RUNTIME_DIR="$4"
export GDK_BACKEND="x11"
exec /usr/bin/python3 /opt/ravenwatch/gui.py
