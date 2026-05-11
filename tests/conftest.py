"""
Pytest configuration and fixtures.

NOTE: For coverage runs, use scripts/run_tests_with_coverage.py instead of 
running pytest directly. This is required because lief (C++ library) crashes 
when pytest-cov instruments code. The script pre-mocks lief before pytest loads.

Usage:
    # For coverage:
    PYTHONPATH=src python scripts/run_tests_with_coverage.py tests/ --cov=pyunidbg
    
    # Without coverage (works normally):
    PYTHONPATH=src pytest tests/
"""

import pytest


