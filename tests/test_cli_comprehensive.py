"""Comprehensive tests for cli/__init__.py to achieve 100% coverage."""

import pytest
from unittest.mock import Mock, MagicMock, patch
import sys
import io


class TestSetupLogging:
    """Tests for setup_logging function."""
    
    def test_setup_logging_default(self):
        """Test default logging setup."""
        from pyunidbg.cli import setup_logging
        logger = setup_logging()
        assert logger is not None
        assert logger.name == "pyunidbg.cli"
    
    def test_setup_logging_verbose(self):
        """Test verbose logging setup."""
        from pyunidbg.cli import setup_logging
        import logging
        logger = setup_logging(verbose=True)
        # verbose should set DEBUG level
        assert logger is not None
    
    def test_setup_logging_quiet(self):
        """Test quiet logging setup."""
        from pyunidbg.cli import setup_logging
        logger = setup_logging(quiet=True)
        assert logger is not None


class TestConsoleWrapper:
    """Tests for Console_ wrapper class."""
    
    def test_console_creation(self):
        """Test Console_ creation."""
        from pyunidbg.cli import Console_
        console = Console_()
        assert console is not None
    
    def test_console_print(self):
        """Test Console_.print method."""
        from pyunidbg.cli import Console_
        console = Console_()
        # Should not raise
        console.print("Hello, World!")
    
    def test_console_print_json(self):
        """Test Console_.print_json method."""
        from pyunidbg.cli import Console_
        console = Console_()
        data = {"key": "value", "number": 42}
        console.print_json(data)
    
    def test_console_print_table(self):
        """Test Console_.print_table method."""
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_table(
            title="Test Table",
            columns=["Name", "Value"],
            rows=[["foo", "bar"], ["baz", "qux"]]
        )
    
    def test_console_print_panel(self):
        """Test Console_.print_panel method."""
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_panel("Panel content", title="Test Panel")
    
    def test_console_print_panel_no_title(self):
        """Test Console_.print_panel without title."""
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_panel("Panel content")
    
    def test_console_print_error(self, capsys):
        """Test Console_.print_error method."""
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_error("Something went wrong")
        # Error should be printed to stderr
    
    def test_console_print_success(self):
        """Test Console_.print_success method."""
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_success("Operation completed")


class TestConsoleWithoutRich:
    """Tests for Console_ without Rich library."""
    
    def test_console_print_without_rich(self, capsys):
        """Test print without Rich."""
        from pyunidbg.cli import Console_
        console = Console_()
        console._console = None  # Simulate no Rich
        console.print("Plain text output")
        captured = capsys.readouterr()
        assert "Plain text output" in captured.out
    
    def test_console_print_json_without_rich(self, capsys):
        """Test print_json without Rich."""
        from pyunidbg.cli import Console_
        console = Console_()
        console._console = None
        console.print_json({"key": "value"})
        captured = capsys.readouterr()
        assert "key" in captured.out
        assert "value" in captured.out


class TestCLIExports:
    """Tests for CLI module exports."""
    
    def test_cli_exports(self):
        """Test all expected exports."""
        from pyunidbg.cli import (
            CLI,
            CLICommand,
            CLIContext,
            main,
            run_cli,
        )
        assert CLI is not None
        assert CLICommand is not None
        assert CLIContext is not None
        assert callable(main)
        assert callable(run_cli)


class TestRichAvailable:
    """Tests for RICH_AVAILABLE flag."""
    
    def test_rich_available_flag(self):
        """Test RICH_AVAILABLE is defined."""
        from pyunidbg.cli import RICH_AVAILABLE
        assert isinstance(RICH_AVAILABLE, bool)
