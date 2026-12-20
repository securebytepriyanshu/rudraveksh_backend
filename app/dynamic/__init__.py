"""Dynamic (runtime) analysis: Android emulator sandbox + Frida + traffic capture."""
from .orchestrator import run_dynamic_analysis

__all__ = ["run_dynamic_analysis"]
