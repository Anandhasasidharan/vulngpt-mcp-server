#!/usr/bin/env python3
"""Thin shim — run `vulngpt` command or `python -m server` instead."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from server.__main__ import entry
entry()
