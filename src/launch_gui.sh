#!/bin/bash
exec pkexec /opt/ravenwatch/gui_root.sh \
    "${DISPLAY:-:0}" \
    "${XAUTHORITY:-$HOME/.Xauthority}" \
    "$WAYLAND_DISPLAY" \
    "$XDG_RUNTIME_DIR"
