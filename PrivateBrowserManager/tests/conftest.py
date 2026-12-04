"""Shared pytest fixtures and import path configuration for PrivateBrowserManager tests."""

from __future__ import annotations

from pathlib import Path
import sys

# Ensure repository root is importable regardless of working directory
REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
