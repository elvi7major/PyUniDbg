"""
Comprehensive tests for CLI module to achieve 100% coverage.

Tests all command execution paths with proper mocking.
"""

import pytest
import sys
import json
import argparse
from pathlib import Path
from unittest.mock import Mock, MagicMock, patch, mock_open
from io import StringIO


# ==================== Test Console_ class uncovered methods ====================

class TestConsoleUncovered:
    """Test uncovered Console_ methods."""
    
    def test_print_warning_with_rich(self):
        """Test print_warning with Rich available."""
        from pyunidbg.cli import Console_, RICH_AVAILABLE
        
        console = Console_()
        # Just call it - the implementation handles Rich or fallback
        console.print_warning("test warning")
    
    def test_print_warning_without_rich(self):
        """Test print_warning without Rich by patching RICH_AVAILABLE."""
        from pyunidbg import cli
        from pyunidbg.cli import Console_
        
        console = Console_()
        # Patch the module-level RICH_AVAILABLE to False
        with patch.object(cli, 'RICH_AVAILABLE', False):
            console.print_warning("test warning")
    
    def test_print_error_without_rich(self):
        """Test print_error without Rich."""
        from pyunidbg import cli
        from pyunidbg.cli import Console_
        
        console = Console_()
        with patch.object(cli, 'RICH_AVAILABLE', False):
            console.print_error("test error")
    
    def test_print_success_without_rich(self):
        """Test print_success without Rich."""
        from pyunidbg import cli
        from pyunidbg.cli import Console_
        
        console = Console_()
        with patch.object(cli, 'RICH_AVAILABLE', False):
            console.print_success("test success")
    
    def test_print_info_without_rich(self):
        """Test print_info without Rich."""
        from pyunidbg import cli
        from pyunidbg.cli import Console_
        
        console = Console_()
        with patch.object(cli, 'RICH_AVAILABLE', False):
            console.print_info("test info")
    
    def test_print_table_without_rich(self):
        """Test print_table without Rich (lines 122-126)."""
        from pyunidbg import cli
        from pyunidbg.cli import Console_
        
        console = Console_()
        with patch.object(cli, 'RICH_AVAILABLE', False):
            console.print_table("Title", ["Col1", "Col2"], [["r1c1", "r1c2"], ["r2c1", "r2c2"]])
    
    def test_print_panel_without_rich(self):
        """Test print_panel without Rich (lines 132-137)."""
        from pyunidbg import cli
        from pyunidbg.cli import Console_
        
        console = Console_()
        with patch.object(cli, 'RICH_AVAILABLE', False):
            console.print_panel("Content text", title="Panel Title")
    
    def test_print_panel_without_rich_no_title(self):
        """Test print_panel without Rich and no title."""
        from pyunidbg import cli
        from pyunidbg.cli import Console_
        
        console = Console_()
        with patch.object(cli, 'RICH_AVAILABLE', False):
            console.print_panel("Content text")
    
    def test_print_tree_without_rich(self):
        """Test print_tree without Rich (lines 170-171, 191-204)."""
        from pyunidbg import cli
        from pyunidbg.cli import Console_
        
        console = Console_()
        items = {
            "dict_key": {"nested": "value"},
            "list_key": ["item1", "item2"],
            "list_with_dict": [{"inner": "val"}],
            "simple": "value"
        }
        with patch.object(cli, 'RICH_AVAILABLE', False):
            console.print_tree("Plain Tree", items)
    
    def test_print_without_console(self):
        """Test print() method without console (line 104-105)."""
        from pyunidbg import cli
        from pyunidbg.cli import Console_
        
        console = Console_()
        console._console = None
        console.print("plain text output")
    
    def test_print_json_without_console(self):
        """Test print_json() method without console (line 111)."""
        from pyunidbg import cli
        from pyunidbg.cli import Console_
        
        console = Console_()
        console._console = None
        console.print_json({"key": "value"})
    
    def test_setup_logging_without_rich(self):
        """Test setup_logging when RICH_AVAILABLE is False (line 80)."""
        from pyunidbg import cli
        
        with patch.object(cli, 'RICH_AVAILABLE', False):
            logger = cli.setup_logging(verbose=True, quiet=False)
            assert logger is not None
    
    def test_console_init_without_rich(self):
        """Test Console_ initialization without Rich (line 97)."""
        from pyunidbg import cli
        from pyunidbg.cli import Console_
        
        with patch.object(cli, 'RICH_AVAILABLE', False):
            console = Console_()
            assert console._console is None
    
    def test_print_info_with_rich(self):
        """Test print_info with Rich."""
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_info("test info")
    
    def test_print_tree_nested_list(self):
        """Test print_tree with nested list items."""
        from pyunidbg.cli import Console_
        console = Console_()
        
        items = {
            "level1": {
                "level2": ["item1", "item2"],
                "level2b": {"deep": "value"}
            },
            "simple": "value"
        }
        console.print_tree("Test Tree", items)
    
    def test_print_tree_list_with_dicts(self):
        """Test print_tree with list containing dicts."""
        from pyunidbg.cli import Console_
        console = Console_()
        
        items = {
            "items": [
                {"name": "item1"},
                {"name": "item2"}
            ]
        }
        console.print_tree("Test", items)


# ==================== Test RunCommand full execution ====================

class TestRunCommandExecution:
    """Test RunCommand execution paths."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = MagicMock()
        module = MagicMock()
        module.name = "libtest.so"
        module.base_address = 0x7000000000
        module.get_function_address.return_value = 0x7000001000
        emu.load_library.return_value = module
        emu.call.return_value = 42
        emu.alloc_string.return_value = 0x8000000000
        return emu
    
    def test_run_library_not_found(self):
        """Test RunCommand with non-existent library."""
        from pyunidbg.cli import RunCommand, CLIContext
        
        cmd = RunCommand()
        args = argparse.Namespace(
            library="/nonexistent/libtest.so",
            function=None,
            args=None,
            arch="arm64",
            api_level=29,
            no_jni_onload=False,
            timeout=0,
            trace=False
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        result = cmd.run(ctx)
        assert result == 1
    
    def test_run_library_success(self, mock_emulator, tmp_path):
        """Test RunCommand successful execution."""
        from pyunidbg.cli import RunCommand, CLIContext
        
        # Create a fake library file
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        cmd = RunCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            function=None,
            args=None,
            arch="arm64",
            api_level=29,
            no_jni_onload=False,
            timeout=0,
            trace=False
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.android.AndroidEmulator', return_value=mock_emulator):
            result = cmd.run(ctx)
        
        assert result == 0
        mock_emulator.load_library.assert_called_once()
    
    def test_run_with_function(self, mock_emulator, tmp_path):
        """Test RunCommand with function call."""
        from pyunidbg.cli import RunCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        cmd = RunCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            function="test_func",
            args=["0x1234", "42", "hello"],
            arch="arm64",
            api_level=29,
            no_jni_onload=True,
            timeout=0,
            trace=False
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.android.AndroidEmulator', return_value=mock_emulator):
            result = cmd.run(ctx)
        
        assert result == 0
        mock_emulator.call.assert_called_once()
    
    def test_run_function_not_found(self, mock_emulator, tmp_path):
        """Test RunCommand when function not found."""
        from pyunidbg.cli import RunCommand, CLIContext
        
        mock_emulator.load_library.return_value.get_function_address.return_value = None
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        cmd = RunCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            function="nonexistent",
            args=None,
            arch="arm64",
            api_level=29,
            no_jni_onload=False,
            timeout=0,
            trace=False
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.android.AndroidEmulator', return_value=mock_emulator):
            result = cmd.run(ctx)
        
        assert result == 1
    
    def test_run_exception_verbose(self, tmp_path):
        """Test RunCommand exception handling with verbose."""
        from pyunidbg.cli import RunCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        cmd = RunCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            function=None,
            args=None,
            arch="arm64",
            api_level=29,
            no_jni_onload=False,
            timeout=0,
            trace=False
        )
        ctx = CLIContext(args=args, verbose=True, quiet=False)
        
        with patch('pyunidbg.android.AndroidEmulator', side_effect=Exception("Test error")):
            result = cmd.run(ctx)
        
        assert result == 1


# ==================== Test AnalyzeCommand full execution ====================

class TestAnalyzeCommandExecution:
    """Test AnalyzeCommand execution paths."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        module = MagicMock()
        module.name = "libtest.so"
        module.get_function_address.return_value = 0x7000001000
        emu.load_library.return_value = module
        return emu
    
    @pytest.fixture
    def mock_coverage(self):
        coverage = MagicMock()
        coverage.get_stats.return_value = MagicMock(
            unique_blocks=100,
            total_blocks=500,
            unique_instructions=1000
        )
        return coverage
    
    def test_analyze_not_found(self):
        """Test AnalyzeCommand with non-existent library."""
        from pyunidbg.cli import AnalyzeCommand, CLIContext
        
        cmd = AnalyzeCommand()
        args = argparse.Namespace(
            library="/nonexistent.so",
            coverage=False,
            trace=False,
            taint=False,
            function=None,
            output=None,
            format="json",
            arch="arm64"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        result = cmd.run(ctx)
        assert result == 1
    
    def test_analyze_with_coverage(self, mock_emulator, mock_coverage, tmp_path):
        """Test AnalyzeCommand with coverage enabled."""
        from pyunidbg.cli import AnalyzeCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        output_path = tmp_path / "coverage.json"
        
        cmd = AnalyzeCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            coverage=True,
            trace=False,
            taint=False,
            function=None,
            output=str(output_path),
            format="json",
            arch="arm64"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.android.AndroidEmulator', return_value=mock_emulator), \
             patch('pyunidbg.analysis.CoverageTracker', return_value=mock_coverage):
            result = cmd.run(ctx)
        
        assert result == 0
    
    def test_analyze_with_coverage_drcov(self, mock_emulator, mock_coverage, tmp_path):
        """Test AnalyzeCommand with drcov output."""
        from pyunidbg.cli import AnalyzeCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        output_path = tmp_path / "coverage.drcov"
        
        cmd = AnalyzeCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            coverage=True,
            trace=False,
            taint=False,
            function="test_func",
            output=str(output_path),
            format="drcov",
            arch="arm64"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.android.AndroidEmulator', return_value=mock_emulator), \
             patch('pyunidbg.analysis.CoverageTracker', return_value=mock_coverage):
            result = cmd.run(ctx)
        
        assert result == 0
        mock_coverage.export_drcov.assert_called_once()
    
    def test_analyze_with_coverage_lcov(self, mock_emulator, mock_coverage, tmp_path):
        """Test AnalyzeCommand with lcov output."""
        from pyunidbg.cli import AnalyzeCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        output_path = tmp_path / "coverage.lcov"
        
        cmd = AnalyzeCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            coverage=True,
            trace=False,
            taint=False,
            function=None,
            output=str(output_path),
            format="lcov",
            arch="arm64"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.android.AndroidEmulator', return_value=mock_emulator), \
             patch('pyunidbg.analysis.CoverageTracker', return_value=mock_coverage):
            result = cmd.run(ctx)
        
        assert result == 0
        mock_coverage.export_lcov.assert_called_once()
    
    def test_analyze_with_trace(self, mock_emulator, tmp_path):
        """Test AnalyzeCommand with tracing enabled."""
        from pyunidbg.cli import AnalyzeCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        output_path = tmp_path / "trace.json"
        
        mock_tracer = MagicMock()
        
        cmd = AnalyzeCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            coverage=False,
            trace=True,
            taint=False,
            function=None,
            output=str(output_path),
            format="json",
            arch="arm64"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.android.AndroidEmulator', return_value=mock_emulator), \
             patch('pyunidbg.analysis.InstructionTracer', return_value=mock_tracer):
            result = cmd.run(ctx)
        
        assert result == 0
        mock_tracer.export.assert_called_once()
    
    def test_analyze_exception_verbose(self, tmp_path):
        """Test AnalyzeCommand exception handling."""
        from pyunidbg.cli import AnalyzeCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        cmd = AnalyzeCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            coverage=False,
            trace=False,
            taint=False,
            function=None,
            output=None,
            format="json",
            arch="arm64"
        )
        ctx = CLIContext(args=args, verbose=True, quiet=False)
        
        with patch('pyunidbg.android.AndroidEmulator', side_effect=Exception("Test error")):
            result = cmd.run(ctx)
        
        assert result == 1


# ==================== Test DebugCommand full execution ====================

class TestDebugCommandExecution:
    """Test DebugCommand execution paths."""
    
    def test_debug_not_found(self):
        """Test DebugCommand with non-existent library."""
        from pyunidbg.cli import DebugCommand, CLIContext
        
        cmd = DebugCommand()
        args = argparse.Namespace(
            library="/nonexistent.so",
            port=1234,
            host="localhost",
            arch="arm64",
            breakpoint=None
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        result = cmd.run(ctx)
        assert result == 1
    
    def test_debug_with_breakpoints(self, tmp_path):
        """Test DebugCommand with breakpoints."""
        from pyunidbg.cli import DebugCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        mock_emu = MagicMock()
        mock_module = MagicMock()
        mock_module.name = "libtest.so"
        mock_module.get_function_address.side_effect = [0x1000, None]
        mock_emu.load_library.return_value = mock_module
        
        mock_gdb = MagicMock()
        
        cmd = DebugCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            port=1234,
            host="localhost",
            arch="arm64",
            breakpoint=["0x2000", "test_func", "nonexistent"]
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.android.AndroidEmulator', return_value=mock_emu), \
             patch('pyunidbg.debug.GDBServer', return_value=mock_gdb):
            result = cmd.run(ctx)
        
        assert result == 0
        mock_gdb.set_breakpoint.assert_called()
        mock_gdb.start.assert_called_once()
    
    def test_debug_exception(self, tmp_path):
        """Test DebugCommand exception handling."""
        from pyunidbg.cli import DebugCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        cmd = DebugCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            port=1234,
            host="localhost",
            arch="arm64",
            breakpoint=None
        )
        ctx = CLIContext(args=args, verbose=True, quiet=False)
        
        with patch('pyunidbg.android.AndroidEmulator', side_effect=Exception("Test")):
            result = cmd.run(ctx)
        
        assert result == 1


# ==================== Test InfoCommand full execution ====================

class TestInfoCommandExecution:
    """Test InfoCommand execution paths."""
    
    @pytest.fixture
    def mock_elf(self):
        """Create a mock ELF object."""
        elf = MagicMock()
        elf.header.file_type.name = "SHARED"
        elf.header.machine_type.name = "AARCH64"
        elf.header.entrypoint = 0x1000
        
        # Mock sections
        section = MagicMock()
        section.name = ".text"
        section.virtual_address = 0x1000
        section.size = 0x5000
        section.type.name = "PROGBITS"
        elf.sections = [section]
        
        # Mock symbols
        symbol = MagicMock()
        symbol.name = "test_symbol"
        symbol.value = 0x1000
        symbol.type.name = "FUNC"
        symbol.binding.name = "GLOBAL"
        elf.symbols = [symbol]
        
        # Mock imports
        import_sym = MagicMock()
        import_sym.name = "malloc"
        import_sym.type.name = "FUNC"
        elf.imported_symbols = [import_sym]
        
        # Mock libraries
        elf.libraries = ["libc.so", "libm.so"]
        
        return elf
    
    def test_info_not_found(self):
        """Test InfoCommand with non-existent library."""
        from pyunidbg.cli import InfoCommand, CLIContext
        
        cmd = InfoCommand()
        args = argparse.Namespace(
            library="/nonexistent.so",
            symbols=False,
            exports=False,
            imports=False,
            sections=False,
            deps=False,
            json=False
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        result = cmd.run(ctx)
        assert result == 1
    
    def test_info_parse_fails(self, tmp_path):
        """Test InfoCommand when ELF parse fails."""
        from pyunidbg.cli import InfoCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"not an elf")
        
        cmd = InfoCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            symbols=False,
            exports=False,
            imports=False,
            sections=False,
            deps=False,
            json=False
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('lief.parse', return_value=None):
            result = cmd.run(ctx)
        
        assert result == 1
    
    def test_info_json_output(self, mock_elf, tmp_path):
        """Test InfoCommand with JSON output."""
        from pyunidbg.cli import InfoCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        cmd = InfoCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            symbols=False,
            exports=False,
            imports=False,
            sections=False,
            deps=False,
            json=True
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('lief.parse', return_value=mock_elf):
            result = cmd.run(ctx)
        
        assert result == 0
    
    def test_info_with_deps(self, mock_elf, tmp_path):
        """Test InfoCommand showing dependencies."""
        from pyunidbg.cli import InfoCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        cmd = InfoCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            symbols=False,
            exports=False,
            imports=False,
            sections=False,
            deps=True,
            json=False
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('lief.parse', return_value=mock_elf):
            result = cmd.run(ctx)
        
        assert result == 0
    
    def test_info_with_sections(self, mock_elf, tmp_path):
        """Test InfoCommand showing sections."""
        from pyunidbg.cli import InfoCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        cmd = InfoCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            symbols=False,
            exports=False,
            imports=False,
            sections=True,
            deps=False,
            json=False
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('lief.parse', return_value=mock_elf):
            result = cmd.run(ctx)
        
        assert result == 0
    
    def test_info_with_symbols(self, mock_elf, tmp_path):
        """Test InfoCommand showing symbols."""
        from pyunidbg.cli import InfoCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        # Add many symbols to trigger limit
        symbols = []
        for i in range(60):
            sym = MagicMock()
            sym.name = f"symbol_{i}"
            sym.value = 0x1000 + i
            sym.type.name = "FUNC"
            sym.binding.name = "GLOBAL"
            symbols.append(sym)
        mock_elf.symbols = symbols
        
        cmd = InfoCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            symbols=True,
            exports=False,
            imports=False,
            sections=False,
            deps=False,
            json=False
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('lief.parse', return_value=mock_elf):
            result = cmd.run(ctx)
        
        assert result == 0
    
    def test_info_with_exports(self, mock_elf, tmp_path):
        """Test InfoCommand showing exports only."""
        from pyunidbg.cli import InfoCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        cmd = InfoCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            symbols=False,
            exports=True,
            imports=False,
            sections=False,
            deps=False,
            json=False
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('lief.parse', return_value=mock_elf):
            result = cmd.run(ctx)
        
        assert result == 0
    
    def test_info_with_imports(self, mock_elf, tmp_path):
        """Test InfoCommand showing imports."""
        from pyunidbg.cli import InfoCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        # Add many imports to trigger limit
        imports = []
        for i in range(60):
            sym = MagicMock()
            sym.name = f"import_{i}"
            sym.type.name = "FUNC"
            imports.append(sym)
        mock_elf.imported_symbols = imports
        
        cmd = InfoCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            symbols=False,
            exports=False,
            imports=True,
            sections=False,
            deps=False,
            json=False
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('lief.parse', return_value=mock_elf):
            result = cmd.run(ctx)
        
        assert result == 0
    
    def test_info_exception(self, tmp_path):
        """Test InfoCommand exception handling."""
        from pyunidbg.cli import InfoCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        cmd = InfoCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            symbols=False,
            exports=False,
            imports=False,
            sections=False,
            deps=False,
            json=False
        )
        ctx = CLIContext(args=args, verbose=True, quiet=False)
        
        with patch('lief.parse', side_effect=Exception("Test")):
            result = cmd.run(ctx)
        
        assert result == 1


# ==================== Test DisasmCommand full execution ====================

class TestDisasmCommandExecution:
    """Test DisasmCommand execution paths."""
    
    @pytest.fixture
    def mock_elf(self):
        elf = MagicMock()
        elf.header.entrypoint = 0x1000
        
        symbol = MagicMock()
        symbol.name = "test_func"
        symbol.value = 0x2000
        symbol.size = 100
        elf.symbols = [symbol]
        
        # Return ARM64 NOP instructions
        elf.get_content_from_virtual_address.return_value = b"\x1f\x20\x03\xd5" * 20
        return elf
    
    def test_disasm_not_found(self):
        """Test DisasmCommand with non-existent library."""
        from pyunidbg.cli import DisasmCommand, CLIContext
        
        cmd = DisasmCommand()
        args = argparse.Namespace(
            library="/nonexistent.so",
            function=None,
            address=None,
            count=20,
            arch="arm64",
            syntax="intel"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        result = cmd.run(ctx)
        assert result == 1
    
    def test_disasm_parse_fails(self, tmp_path):
        """Test DisasmCommand when ELF parse fails."""
        from pyunidbg.cli import DisasmCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"not elf")
        
        cmd = DisasmCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            function=None,
            address=None,
            count=20,
            arch="arm64",
            syntax="intel"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('lief.parse', return_value=None):
            result = cmd.run(ctx)
        
        assert result == 1
    
    def test_disasm_function_not_found(self, mock_elf, tmp_path):
        """Test DisasmCommand when function not found."""
        from pyunidbg.cli import DisasmCommand, CLIContext
        
        mock_elf.symbols = []  # No symbols
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        cmd = DisasmCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            function="nonexistent",
            address=None,
            count=20,
            arch="arm64",
            syntax="intel"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('lief.parse', return_value=mock_elf):
            result = cmd.run(ctx)
        
        assert result == 1
    
    def test_disasm_by_function(self, mock_elf, tmp_path):
        """Test DisasmCommand by function name."""
        from pyunidbg.cli import DisasmCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        mock_cs = MagicMock()
        mock_insn = MagicMock()
        mock_insn.address = 0x2000
        mock_insn.bytes = b"\x1f\x20\x03\xd5"
        mock_insn.mnemonic = "nop"
        mock_insn.op_str = ""
        mock_cs.disasm.return_value = [mock_insn]
        
        cmd = DisasmCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            function="test_func",
            address=None,
            count=10,
            arch="arm64",
            syntax="intel"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('lief.parse', return_value=mock_elf), \
             patch('capstone.Cs', return_value=mock_cs):
            result = cmd.run(ctx)
        
        assert result == 0
    
    def test_disasm_by_address_hex(self, mock_elf, tmp_path):
        """Test DisasmCommand by hex address."""
        from pyunidbg.cli import DisasmCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        mock_cs = MagicMock()
        mock_cs.disasm.return_value = []
        
        cmd = DisasmCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            function=None,
            address="0x3000",
            count=10,
            arch="arm64",
            syntax="intel"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('lief.parse', return_value=mock_elf), \
             patch('capstone.Cs', return_value=mock_cs):
            result = cmd.run(ctx)
        
        assert result == 0
    
    def test_disasm_by_address_decimal(self, mock_elf, tmp_path):
        """Test DisasmCommand by decimal address."""
        from pyunidbg.cli import DisasmCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        mock_cs = MagicMock()
        mock_cs.disasm.return_value = []
        
        cmd = DisasmCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            function=None,
            address="12288",
            count=10,
            arch="arm64",
            syntax="intel"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('lief.parse', return_value=mock_elf), \
             patch('capstone.Cs', return_value=mock_cs):
            result = cmd.run(ctx)
        
        assert result == 0
    
    def test_disasm_entry_point(self, mock_elf, tmp_path):
        """Test DisasmCommand at entry point (default)."""
        from pyunidbg.cli import DisasmCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        mock_cs = MagicMock()
        mock_cs.disasm.return_value = []
        
        cmd = DisasmCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            function=None,
            address=None,
            count=10,
            arch="arm64",
            syntax="intel"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('lief.parse', return_value=mock_elf), \
             patch('capstone.Cs', return_value=mock_cs):
            result = cmd.run(ctx)
        
        assert result == 0
    
    def test_disasm_arm32(self, mock_elf, tmp_path):
        """Test DisasmCommand with ARM32."""
        from pyunidbg.cli import DisasmCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        mock_cs = MagicMock()
        mock_cs.disasm.return_value = []
        
        cmd = DisasmCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            function=None,
            address=None,
            count=10,
            arch="arm",
            syntax="intel"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('lief.parse', return_value=mock_elf), \
             patch('capstone.Cs', return_value=mock_cs):
            result = cmd.run(ctx)
        
        assert result == 0
    
    def test_disasm_exception(self, tmp_path):
        """Test DisasmCommand exception handling."""
        from pyunidbg.cli import DisasmCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        cmd = DisasmCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            function=None,
            address=None,
            count=10,
            arch="arm64",
            syntax="intel"
        )
        ctx = CLIContext(args=args, verbose=True, quiet=False)
        
        with patch('lief.parse', side_effect=Exception("Test")):
            result = cmd.run(ctx)
        
        assert result == 1


# ==================== Test HookCommand full execution ====================

class TestHookCommandExecution:
    """Test HookCommand execution paths."""
    
    def test_hook_library_not_found(self):
        """Test HookCommand with non-existent library."""
        from pyunidbg.cli import HookCommand, CLIContext
        
        cmd = HookCommand()
        args = argparse.Namespace(
            library="/nonexistent.so",
            script="/script.py",
            function=None,
            arch="arm64"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        result = cmd.run(ctx)
        assert result == 1
    
    def test_hook_script_not_found(self, tmp_path):
        """Test HookCommand with non-existent script."""
        from pyunidbg.cli import HookCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        cmd = HookCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            script="/nonexistent.py",
            function=None,
            arch="arm64"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        result = cmd.run(ctx)
        assert result == 1
    
    def test_hook_success(self, tmp_path):
        """Test HookCommand successful execution."""
        from pyunidbg.cli import HookCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        script_path = tmp_path / "hook.py"
        script_path.write_text("# Hook script\nprint('Hooked!')")
        
        mock_emu = MagicMock()
        mock_module = MagicMock()
        mock_module.name = "libtest.so"
        mock_emu.load_library.return_value = mock_module
        
        cmd = HookCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            script=str(script_path),
            function=None,
            arch="arm64"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.android.AndroidEmulator', return_value=mock_emu):
            result = cmd.run(ctx)
        
        assert result == 0
    
    def test_hook_with_function(self, tmp_path):
        """Test HookCommand with function call."""
        from pyunidbg.cli import HookCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        script_path = tmp_path / "hook.py"
        script_path.write_text("pass")
        
        mock_emu = MagicMock()
        mock_module = MagicMock()
        mock_module.name = "libtest.so"
        mock_module.get_function_address.return_value = 0x1000
        mock_emu.load_library.return_value = mock_module
        mock_emu.call.return_value = 0
        
        cmd = HookCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            script=str(script_path),
            function="test_func",
            arch="arm64"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.android.AndroidEmulator', return_value=mock_emu):
            result = cmd.run(ctx)
        
        assert result == 0
        mock_emu.call.assert_called_once()
    
    def test_hook_exception(self, tmp_path):
        """Test HookCommand exception handling."""
        from pyunidbg.cli import HookCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        script_path = tmp_path / "hook.py"
        script_path.write_text("pass")
        
        cmd = HookCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            script=str(script_path),
            function=None,
            arch="arm64"
        )
        ctx = CLIContext(args=args, verbose=True, quiet=False)
        
        with patch('pyunidbg.android.AndroidEmulator', side_effect=Exception("Test")):
            result = cmd.run(ctx)
        
        assert result == 1


# ==================== Test ExportCommand full execution ====================

class TestExportCommandExecution:
    """Test ExportCommand execution paths."""
    
    def test_export_not_found(self):
        """Test ExportCommand with non-existent library."""
        from pyunidbg.cli import ExportCommand, CLIContext
        
        cmd = ExportCommand()
        args = argparse.Namespace(
            library="/nonexistent.so",
            output="/output.json",
            format="json",
            type="info",
            function=None,
            arch="arm64"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        result = cmd.run(ctx)
        assert result == 1
    
    @pytest.mark.skip(
        reason="0.2.0 ExportCommand path-resolution refactor; mocks need realignment. "
        "Tracked in PyUniDbg issue \"Mock-based test suites need realignment for 0.2.0\"."
    )
    def test_export_success(self, tmp_path):
        """Test ExportCommand successful execution."""
        from pyunidbg.cli import ExportCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        output_path = tmp_path / "output.json"
        
        mock_emu = MagicMock()
        mock_module = MagicMock()
        mock_module.name = "libtest.so"
        mock_emu.load_library.return_value = mock_module
        
        mock_report_gen = MagicMock()
        mock_report = MagicMock()
        mock_report_gen.generate.return_value = mock_report
        
        cmd = ExportCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            output=str(output_path),
            format="json",
            type="info",
            function=None,
            arch="arm64"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.android.AndroidEmulator', return_value=mock_emu), \
             patch('pyunidbg.reports.ReportGenerator', return_value=mock_report_gen):
            result = cmd.run(ctx)
        
        assert result == 0
        mock_report.export.assert_called_once()
    
    @pytest.mark.skip(
        reason="0.2.0 ExportCommand path-resolution refactor; mocks need realignment. "
        "Tracked in PyUniDbg issue \"Mock-based test suites need realignment for 0.2.0\"."
    )
    def test_export_with_function(self, tmp_path):
        """Test ExportCommand with function analysis."""
        from pyunidbg.cli import ExportCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        output_path = tmp_path / "output.html"
        
        mock_emu = MagicMock()
        mock_module = MagicMock()
        mock_module.name = "libtest.so"
        mock_module.get_function_address.return_value = 0x1000
        mock_emu.load_library.return_value = mock_module
        
        mock_report_gen = MagicMock()
        mock_report = MagicMock()
        mock_report_gen.generate.return_value = mock_report
        
        cmd = ExportCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            output=str(output_path),
            format="html",
            type="report",
            function="test_func",
            arch="arm64"
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.android.AndroidEmulator', return_value=mock_emu), \
             patch('pyunidbg.reports.ReportGenerator', return_value=mock_report_gen):
            result = cmd.run(ctx)
        
        assert result == 0
        mock_report_gen.start_recording.assert_called_once()
        mock_emu.call.assert_called_once()
    
    def test_export_exception(self, tmp_path):
        """Test ExportCommand exception handling."""
        from pyunidbg.cli import ExportCommand, CLIContext
        
        lib_path = tmp_path / "libtest.so"
        lib_path.write_bytes(b"\x7fELF")
        
        cmd = ExportCommand()
        args = argparse.Namespace(
            library=str(lib_path),
            output="/output.json",
            format="json",
            type="info",
            function=None,
            arch="arm64"
        )
        ctx = CLIContext(args=args, verbose=True, quiet=False)
        
        with patch('pyunidbg.android.AndroidEmulator', side_effect=Exception("Test")):
            result = cmd.run(ctx)
        
        assert result == 1


# ==================== Test ConfigCommand full execution ====================

class TestConfigCommandExecution:
    """Test ConfigCommand execution paths."""
    
    def test_config_show_path(self):
        """Test ConfigCommand showing config path."""
        from pyunidbg.cli import ConfigCommand, CLIContext
        from pathlib import Path
        
        mock_config = MagicMock()
        
        cmd = ConfigCommand()
        args = argparse.Namespace(
            show=False,
            set=None,
            get=None,
            reset=False,
            path=True
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.config.Config') as MockConfig, \
             patch('pyunidbg.config.get_config_path', return_value=Path("/path/to/config")):
            MockConfig.load.return_value = mock_config
            result = cmd.run(ctx)
        
        assert result == 0
    
    def test_config_reset(self):
        """Test ConfigCommand reset."""
        from pyunidbg.cli import ConfigCommand, CLIContext
        
        mock_config = MagicMock()
        
        cmd = ConfigCommand()
        args = argparse.Namespace(
            show=False,
            set=None,
            get=None,
            reset=True,
            path=False
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.config.Config') as MockConfig:
            MockConfig.load.return_value = mock_config
            MockConfig.return_value = mock_config
            result = cmd.run(ctx)
        
        assert result == 0
        mock_config.save.assert_called()
    
    def test_config_set(self):
        """Test ConfigCommand setting values."""
        from pyunidbg.cli import ConfigCommand, CLIContext
        
        mock_config = MagicMock()
        
        cmd = ConfigCommand()
        args = argparse.Namespace(
            show=False,
            set=["key1=value1", "key2=value2"],
            get=None,
            reset=False,
            path=False
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.config.Config') as MockConfig:
            MockConfig.load.return_value = mock_config
            result = cmd.run(ctx)
        
        assert result == 0
        assert mock_config.set.call_count == 2
        mock_config.save.assert_called_once()
    
    def test_config_set_invalid_format(self):
        """Test ConfigCommand with invalid set format."""
        from pyunidbg.cli import ConfigCommand, CLIContext
        
        mock_config = MagicMock()
        
        cmd = ConfigCommand()
        args = argparse.Namespace(
            show=False,
            set=["invalid_no_equals"],
            get=None,
            reset=False,
            path=False
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.config.Config') as MockConfig:
            MockConfig.load.return_value = mock_config
            result = cmd.run(ctx)
        
        assert result == 1
    
    def test_config_get_exists(self):
        """Test ConfigCommand getting existing value."""
        from pyunidbg.cli import ConfigCommand, CLIContext
        
        mock_config = MagicMock()
        mock_config.get.return_value = "test_value"
        
        cmd = ConfigCommand()
        args = argparse.Namespace(
            show=False,
            set=None,
            get="test_key",
            reset=False,
            path=False
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.config.Config') as MockConfig:
            MockConfig.load.return_value = mock_config
            result = cmd.run(ctx)
        
        assert result == 0
    
    def test_config_get_not_found(self):
        """Test ConfigCommand getting non-existent value."""
        from pyunidbg.cli import ConfigCommand, CLIContext
        
        mock_config = MagicMock()
        mock_config.get.return_value = None
        
        cmd = ConfigCommand()
        args = argparse.Namespace(
            show=False,
            set=None,
            get="nonexistent",
            reset=False,
            path=False
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.config.Config') as MockConfig:
            MockConfig.load.return_value = mock_config
            result = cmd.run(ctx)
        
        assert result == 1
    
    def test_config_show_all(self):
        """Test ConfigCommand showing all config."""
        from pyunidbg.cli import ConfigCommand, CLIContext
        
        mock_config = MagicMock()
        mock_config.to_dict.return_value = {"key": "value"}
        
        cmd = ConfigCommand()
        args = argparse.Namespace(
            show=False,
            set=None,
            get=None,
            reset=False,
            path=False
        )
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch('pyunidbg.config.Config') as MockConfig:
            MockConfig.load.return_value = mock_config
            result = cmd.run(ctx)
        
        assert result == 0


# ==================== Test VersionCommand full execution ====================

class TestVersionCommandExecution:
    """Test VersionCommand execution paths."""
    
    def test_version_text(self):
        """Test VersionCommand text output."""
        from pyunidbg.cli import VersionCommand, CLIContext
        
        cmd = VersionCommand()
        args = argparse.Namespace(json=False)
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        with patch.dict('sys.modules', {
            'unicorn': MagicMock(__version__='2.0.0'),
            'capstone': MagicMock(cs_version=lambda: (4, 0, 0)),
            'lief': MagicMock(__version__='0.17.0')
        }):
            result = cmd.run(ctx)
        
        assert result == 0
    
    def test_version_json(self):
        """Test VersionCommand JSON output."""
        from pyunidbg.cli import VersionCommand, CLIContext
        
        cmd = VersionCommand()
        args = argparse.Namespace(json=True)
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        result = cmd.run(ctx)
        assert result == 0
    
    def test_version_missing_deps(self):
        """Test VersionCommand with missing dependencies."""
        from pyunidbg.cli import VersionCommand, CLIContext
        
        cmd = VersionCommand()
        args = argparse.Namespace(json=False)
        ctx = CLIContext(args=args, verbose=False, quiet=True)
        
        # Simulate import errors
        def raise_import_error(*args):
            raise ImportError()
        
        with patch.dict('sys.modules', {
            'unicorn': None,
            'capstone': None,
            'lief': None
        }):
            result = cmd.run(ctx)
        
        assert result == 0


# ==================== Test CLI main class ====================

class TestCLIMain:
    """Test main CLI class."""
    
    def test_cli_no_command(self):
        """Test CLI with no command prints help."""
        from pyunidbg.cli import CLI
        
        cli = CLI()
        result = cli.run([])
        assert result == 0
    
    def test_cli_unknown_command(self):
        """Test CLI with unknown command - argparse raises SystemExit."""
        from pyunidbg.cli import CLI
        
        cli = CLI()
        # argparse.parse_args raises SystemExit(2) for invalid commands
        with pytest.raises(SystemExit) as exc_info:
            cli.run(["unknown_command"])
        assert exc_info.value.code == 2
    
    def test_cli_version_alias(self):
        """Test CLI version command via alias."""
        from pyunidbg.cli import CLI
        
        cli = CLI()
        result = cli.run(["v"])
        assert result == 0
    
    def test_main_function(self):
        """Test main() function."""
        from pyunidbg.cli import main
        
        with patch('sys.argv', ['pyunidbg']):
            result = main()
        assert result == 0
    
    def test_run_cli_function(self):
        """Test run_cli() function."""
        from pyunidbg.cli import run_cli
        
        with patch('sys.argv', ['pyunidbg', 'version']), \
             pytest.raises(SystemExit) as exc_info:
            run_cli()
        
        assert exc_info.value.code == 0
