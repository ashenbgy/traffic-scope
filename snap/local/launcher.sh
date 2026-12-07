#!/bin/sh
# Starts TrafficScope in the strict snap. GTK 4 and libadwaita come from the gnome extension,
# Python from the core24 base, PyGObject and ss from this snap.
export PYTHONPATH="$SNAP/usr/lib/python3/dist-packages"
exec python3 "$SNAP/lib/trafficscope/app.py" "$@"
