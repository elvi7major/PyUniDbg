#!/usr/bin/env python3
"""
Pytest runner with lief mock for coverage compatibility.

The lief C++ library (nanobind) crashes when pytest-cov instruments code.
This script pre-installs a mock for lief before running pytest to prevent crashes.

Usage:
    python scripts/run_tests_with_coverage.py [pytest args...]
    
Example:
    python scripts/run_tests_with_coverage.py tests/ --cov=pyunidbg --cov-report=term
"""

import sys
from unittest.mock import MagicMock


def create_lief_mock():
    """Create a comprehensive mock for lief library."""
    mock_lief = MagicMock()
    
    # Mock ELF parsing result
    mock_elf = MagicMock()
    mock_elf.segments = []
    mock_elf.sections = []
    mock_elf.symbols = []
    mock_elf.header = MagicMock()
    mock_elf.header.machine_type = MagicMock()
    mock_elf.header.machine_type.value = 183  # EM_AARCH64
    mock_elf.header.identity_class = MagicMock()
    mock_elf.header.identity_class.value = 2  # ELFCLASS64
    mock_elf.header.entrypoint = 0x1000
    mock_elf.imagebase = 0
    mock_elf.virtual_size = 0x10000
    
    # Set up ELF module
    mock_lief.ELF = MagicMock()
    mock_lief.ELF.parse = MagicMock(return_value=mock_elf)
    mock_lief.ELF.ARCH = MagicMock()
    mock_lief.ELF.ARCH.AARCH64 = MagicMock()
    mock_lief.ELF.ARCH.AARCH64.value = 183
    mock_lief.ELF.ARCH.ARM = MagicMock()
    mock_lief.ELF.ARCH.ARM.value = 40
    mock_lief.ELF.ARCH.x86_64 = MagicMock()
    mock_lief.ELF.ARCH.x86_64.value = 62
    mock_lief.ELF.ELF_CLASS = MagicMock()
    mock_lief.ELF.ELF_CLASS.CLASS64 = MagicMock()
    mock_lief.ELF.ELF_CLASS.CLASS64.value = 2
    mock_lief.ELF.ELF_CLASS.CLASS32 = MagicMock()
    mock_lief.ELF.ELF_CLASS.CLASS32.value = 1
    mock_lief.ELF.SEGMENT_TYPES = MagicMock()
    mock_lief.ELF.SEGMENT_TYPES.LOAD = MagicMock()
    mock_lief.ELF.SEGMENT_TYPES.LOAD.value = 1
    mock_lief.ELF.SEGMENT_TYPES.DYNAMIC = MagicMock()
    mock_lief.ELF.SEGMENT_TYPES.DYNAMIC.value = 2
    
    # Top-level parse
    mock_lief.parse = MagicMock(return_value=mock_elf)
    
    return mock_lief


def main():
    # Check if coverage is being requested
    has_coverage = any('--cov' in arg for arg in sys.argv)
    
    if has_coverage:
        # Install lief mock BEFORE importing pytest
        mock_lief = create_lief_mock()
        sys.modules['lief'] = mock_lief
        sys.modules['lief.ELF'] = mock_lief.ELF
        print("NOTE: lief mocked for coverage compatibility")
    
    # Now import and run pytest
    import pytest
    
    # Remove script name from args, pass rest to pytest
    args = sys.argv[1:] if len(sys.argv) > 1 else ['tests/']
    sys.exit(pytest.main(args))


if __name__ == '__main__':
    main()
