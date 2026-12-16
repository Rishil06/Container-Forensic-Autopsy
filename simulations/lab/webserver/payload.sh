#!/bin/sh
# HARMLESS lab payload. Only prints a line and writes a marker file inside the victim container.
echo "LAB payload executed (harmless test script)"
echo "lab-marker" > /tmp/.lab_marker
