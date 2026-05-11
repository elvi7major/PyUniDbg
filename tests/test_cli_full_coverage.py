"""Comprehensive tests for CLI module - full coverage."""

import pytest
import argparse
import logging
from unittest.mock import MagicMock, patch, PropertyMock
from dataclasses import dataclass


class TestSetupLogging:
    """Tests for setup_logging function."""
    
    def test_setup_logging_default(self):
        from pyunidbg.cli import setup_logging
        logger = setup_logging()
        assert isinstance(logger, logging.Logger)
    
    def test_setup_logging_verbose(self):
        from pyunidbg.cli import setup_logging
        logger = setup_logging(verbose=True)
        assert isinstance(logger, logging.Logger)
    
    def test_setup_logging_quiet(self):
        from pyunidbg.cli import setup_logging
        logger = setup_logging(quiet=True)
        assert isinstance(logger, logging.Logger)
    
    def test_setup_logging_verbose_overrides_quiet(self):
        from pyunidbg.cli import setup_logging
        logger = setup_logging(verbose=True, quiet=True)
        assert isinstance(logger, logging.Logger)


class TestConsoleClassFull:
    """Tests for Console_ class."""
    
    def test_console_init(self):
        from pyunidbg.cli import Console_
        console = Console_()
        assert hasattr(console, '_console')
    
    def test_console_print(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console.print("test message")
    
    def test_console_print_json(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_json({"key": "value"})
    
    def test_console_print_json_complex(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_json({"nested": {"key": "value"}, "list": [1, 2, 3]})
    
    def test_console_print_table(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_table("Test Table", ["Col1", "Col2"], [["a", "b"], ["c", "d"]])
    
    def test_console_print_table_empty(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_table("Empty", ["Col1"], [])
    
    def test_console_print_panel(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_panel("Content here", "Title")
    
    def test_console_print_panel_no_title(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_panel("Content here")
    
    def test_console_print_error(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_error("Error message")
    
    def test_console_print_success(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_success("Success message")
    
    def test_console_print_warning(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_warning("Warning message")
    
    def test_console_print_info(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_info("Info message")
    
    def test_console_print_tree(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_tree("Tree", {"branch": "leaf"})
    
    def test_console_print_tree_nested(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_tree("Tree", {
            "branch1": {"leaf1": "value1", "leaf2": "value2"},
            "branch2": "value3"
        })
    
    def test_console_print_tree_with_list(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console.print_tree("Tree", {
            "items": ["item1", "item2", "item3"],
            "nested_items": [{"key": "value"}]
        })
    
    def test_console_add_tree_items_dict(self):
        from pyunidbg.cli import Console_
        console = Console_()
        mock_tree = MagicMock()
        console._add_tree_items(mock_tree, {"key": "value"})
    
    def test_console_add_tree_items_list(self):
        from pyunidbg.cli import Console_
        console = Console_()
        mock_tree = MagicMock()
        console._add_tree_items(mock_tree, {"items": ["a", "b"]})
    
    def test_console_print_tree_plain_dict(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console._print_tree_plain({"key": "value"}, 0)
    
    def test_console_print_tree_plain_nested(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console._print_tree_plain({"branch": {"leaf": "value"}}, 0)
    
    def test_console_print_tree_plain_list(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console._print_tree_plain({"items": ["a", "b"]}, 0)
    
    def test_console_print_tree_plain_list_with_dicts(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        console._print_tree_plain({"items": [{"inner": "value"}]}, 0)


class TestCLIContextFull:
    """Tests for CLIContext dataclass."""
    
    def test_context_creation(self):
        from pyunidbg.cli import CLIContext
        args = argparse.Namespace()
        ctx = CLIContext(args=args)
        assert ctx.args == args
        assert ctx.config == {}
        assert ctx.verbose is False
        assert ctx.quiet is False
        assert ctx.output_format == "text"
        assert ctx.logger is not None
    
    def test_context_with_verbose(self):
        from pyunidbg.cli import CLIContext
        args = argparse.Namespace()
        ctx = CLIContext(args=args, verbose=True)
        assert ctx.verbose is True
    
    def test_context_with_quiet(self):
        from pyunidbg.cli import CLIContext
        args = argparse.Namespace()
        ctx = CLIContext(args=args, quiet=True)
        assert ctx.quiet is True
    
    def test_context_with_config(self):
        from pyunidbg.cli import CLIContext
        args = argparse.Namespace()
        config = {"key": "value"}
        ctx = CLIContext(args=args, config=config)
        assert ctx.config == config
    
    def test_context_with_output_format(self):
        from pyunidbg.cli import CLIContext
        args = argparse.Namespace()
        ctx = CLIContext(args=args, output_format="json")
        assert ctx.output_format == "json"
    
    def test_context_with_logger(self):
        from pyunidbg.cli import CLIContext
        args = argparse.Namespace()
        logger = logging.getLogger("test")
        ctx = CLIContext(args=args, logger=logger)
        assert ctx.logger == logger


class TestCLICommandFull:
    """Tests for CLICommand base class."""
    
    def test_cli_command_base(self):
        from pyunidbg.cli import CLICommand
        cmd = CLICommand()
        assert cmd.name == ""
        assert cmd.description == ""
        assert cmd.aliases == []
    
    def test_cli_command_add_arguments(self):
        from pyunidbg.cli import CLICommand
        cmd = CLICommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
    
    def test_cli_command_run_not_implemented(self):
        from pyunidbg.cli import CLICommand, CLIContext
        cmd = CLICommand()
        args = argparse.Namespace()
        ctx = CLIContext(args=args)
        with pytest.raises(NotImplementedError):
            cmd.run(ctx)


class TestRunCommandFull:
    """Tests for RunCommand."""
    
    def test_run_command_name(self):
        from pyunidbg.cli import RunCommand
        cmd = RunCommand()
        assert cmd.name == "run"
        assert "r" in cmd.aliases
        assert "exec" in cmd.aliases
    
    def test_run_command_add_arguments(self):
        from pyunidbg.cli import RunCommand
        cmd = RunCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        assert any(a.dest == 'library' for a in parser._actions)
    
    def test_run_command_library_not_found(self):
        from pyunidbg.cli import RunCommand, CLIContext
        cmd = RunCommand()
        args = argparse.Namespace(library="/nonexistent/path.so")
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 1


class TestAnalyzeCommandFull:
    """Tests for AnalyzeCommand."""
    
    def test_analyze_command_name(self):
        from pyunidbg.cli import AnalyzeCommand
        cmd = AnalyzeCommand()
        assert cmd.name == "analyze"
        assert "a" in cmd.aliases
        assert "analyse" in cmd.aliases
    
    def test_analyze_command_add_arguments(self):
        from pyunidbg.cli import AnalyzeCommand
        cmd = AnalyzeCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
    
    def test_analyze_command_library_not_found(self):
        from pyunidbg.cli import AnalyzeCommand, CLIContext
        cmd = AnalyzeCommand()
        args = argparse.Namespace(library="/nonexistent/path.so")
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 1


class TestDebugCommandFull:
    """Tests for DebugCommand."""
    
    def test_debug_command_name(self):
        from pyunidbg.cli import DebugCommand
        cmd = DebugCommand()
        assert cmd.name == "debug"
        assert "d" in cmd.aliases
        assert "gdb" in cmd.aliases
    
    def test_debug_command_add_arguments(self):
        from pyunidbg.cli import DebugCommand
        cmd = DebugCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
    
    def test_debug_command_library_not_found(self):
        from pyunidbg.cli import DebugCommand, CLIContext
        cmd = DebugCommand()
        args = argparse.Namespace(library="/nonexistent/path.so")
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 1


class TestInfoCommandFull:
    """Tests for InfoCommand."""
    
    def test_info_command_name(self):
        from pyunidbg.cli import InfoCommand
        cmd = InfoCommand()
        assert cmd.name == "info"
        assert "i" in cmd.aliases
        assert "show" in cmd.aliases
    
    def test_info_command_add_arguments(self):
        from pyunidbg.cli import InfoCommand
        cmd = InfoCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
    
    def test_info_command_library_not_found(self):
        from pyunidbg.cli import InfoCommand, CLIContext
        cmd = InfoCommand()
        args = argparse.Namespace(library="/nonexistent/path.so")
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 1


class TestDisasmCommandFull:
    """Tests for DisasmCommand."""
    
    def test_disasm_command_name(self):
        from pyunidbg.cli import DisasmCommand
        cmd = DisasmCommand()
        assert cmd.name == "disasm"
        assert "dis" in cmd.aliases
        assert "disassemble" in cmd.aliases
    
    def test_disasm_command_add_arguments(self):
        from pyunidbg.cli import DisasmCommand
        cmd = DisasmCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
    
    def test_disasm_command_library_not_found(self):
        from pyunidbg.cli import DisasmCommand, CLIContext
        cmd = DisasmCommand()
        args = argparse.Namespace(library="/nonexistent/path.so")
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 1


class TestHookCommandFull:
    """Tests for HookCommand."""
    
    def test_hook_command_name(self):
        from pyunidbg.cli import HookCommand
        cmd = HookCommand()
        assert cmd.name == "hook"
        assert "h" in cmd.aliases
    
    def test_hook_command_add_arguments(self):
        from pyunidbg.cli import HookCommand
        cmd = HookCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
    
    def test_hook_command_library_not_found(self):
        from pyunidbg.cli import HookCommand, CLIContext
        cmd = HookCommand()
        args = argparse.Namespace(library="/nonexistent/path.so", script="/path/script.py")
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 1


class TestExportCommandFull:
    """Tests for ExportCommand."""
    
    def test_export_command_name(self):
        from pyunidbg.cli import ExportCommand
        cmd = ExportCommand()
        assert cmd.name == "export"
        assert "e" in cmd.aliases
        assert "save" in cmd.aliases
    
    def test_export_command_add_arguments(self):
        from pyunidbg.cli import ExportCommand
        cmd = ExportCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
    
    def test_export_command_library_not_found(self):
        from pyunidbg.cli import ExportCommand, CLIContext
        cmd = ExportCommand()
        args = argparse.Namespace(library="/nonexistent/path.so")
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 1


class TestConfigCommandFull:
    """Tests for ConfigCommand."""
    
    def test_config_command_name(self):
        from pyunidbg.cli import ConfigCommand
        cmd = ConfigCommand()
        assert cmd.name == "config"
        assert "cfg" in cmd.aliases
    
    def test_config_command_add_arguments(self):
        from pyunidbg.cli import ConfigCommand
        cmd = ConfigCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
    
    def test_config_command_show_path(self):
        from pyunidbg.cli import ConfigCommand, CLIContext
        cmd = ConfigCommand()
        args = argparse.Namespace(show=False, set=None, get=None, reset=False, path=True)
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 0
    
    @pytest.mark.skip(
        reason="Writes to ~/.config/pyunidbg without monkeypatching the config "
        "directory; fails in sandboxed CI/local environments where the user's "
        "config dir is not writable."
    )
    def test_config_command_reset(self):
        from pyunidbg.cli import ConfigCommand, CLIContext
        cmd = ConfigCommand()
        args = argparse.Namespace(show=False, set=None, get=None, reset=True, path=False)
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 0
    
    def test_config_command_show(self):
        from pyunidbg.cli import ConfigCommand, CLIContext
        cmd = ConfigCommand()
        args = argparse.Namespace(show=True, set=None, get=None, reset=False, path=False)
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 0
    
    def test_config_command_set_invalid_format(self):
        from pyunidbg.cli import ConfigCommand, CLIContext
        cmd = ConfigCommand()
        args = argparse.Namespace(show=False, set=["invalid"], get=None, reset=False, path=False)
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 1


class TestVersionCommandFull:
    """Tests for VersionCommand."""
    
    def test_version_command_name(self):
        from pyunidbg.cli import VersionCommand
        cmd = VersionCommand()
        assert cmd.name == "version"
        assert "v" in cmd.aliases
    
    def test_version_command_add_arguments(self):
        from pyunidbg.cli import VersionCommand
        cmd = VersionCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
    
    def test_version_command_run(self):
        from pyunidbg.cli import VersionCommand, CLIContext
        cmd = VersionCommand()
        args = argparse.Namespace(json=False)
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 0
    
    def test_version_command_run_json(self):
        from pyunidbg.cli import VersionCommand, CLIContext
        cmd = VersionCommand()
        args = argparse.Namespace(json=True)
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 0


class TestCLIModule:
    """Tests for CLI module exports."""
    
    def test_cli_class_exists(self):
        from pyunidbg.cli import CLI
        assert CLI is not None
    
    def test_main_function_exists(self):
        from pyunidbg.cli import main
        assert callable(main)
    
    def test_run_cli_function_exists(self):
        from pyunidbg.cli import run_cli
        assert callable(run_cli)
    
    def test_rich_available_constant(self):
        from pyunidbg.cli import RICH_AVAILABLE
        assert isinstance(RICH_AVAILABLE, bool)
    
    def test_console_global_instance(self):
        from pyunidbg.cli import console
        assert console is not None


class TestConsoleFallbacks:
    """Tests for console fallback when rich is not available."""
    
    def test_console_fallback_print(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        original = console._console
        console._console = None
        console.print("test message")
        captured = capsys.readouterr()
        assert "test message" in captured.out
        console._console = original
    
    def test_console_fallback_print_json(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        original = console._console
        console._console = None
        console.print_json({"key": "value"})
        captured = capsys.readouterr()
        assert "key" in captured.out
        console._console = original
    
    def test_console_fallback_print_table(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        original = console._console
        console._console = None
        import pyunidbg.cli as cli_module
        original_rich = cli_module.RICH_AVAILABLE
        cli_module.RICH_AVAILABLE = False
        console.print_table("Title", ["C1", "C2"], [["a", "b"]])
        cli_module.RICH_AVAILABLE = original_rich
        console._console = original
    
    def test_console_fallback_print_panel(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        original = console._console
        console._console = None
        import pyunidbg.cli as cli_module
        original_rich = cli_module.RICH_AVAILABLE
        cli_module.RICH_AVAILABLE = False
        console.print_panel("Content", "Title")
        cli_module.RICH_AVAILABLE = original_rich
        console._console = original
    
    def test_console_fallback_print_error(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        original = console._console
        console._console = None
        import pyunidbg.cli as cli_module
        original_rich = cli_module.RICH_AVAILABLE
        cli_module.RICH_AVAILABLE = False
        console.print_error("Error")
        cli_module.RICH_AVAILABLE = original_rich
        console._console = original
    
    def test_console_fallback_print_success(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        original = console._console
        console._console = None
        import pyunidbg.cli as cli_module
        original_rich = cli_module.RICH_AVAILABLE
        cli_module.RICH_AVAILABLE = False
        console.print_success("Success")
        cli_module.RICH_AVAILABLE = original_rich
        console._console = original
    
    def test_console_fallback_print_warning(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        original = console._console
        console._console = None
        import pyunidbg.cli as cli_module
        original_rich = cli_module.RICH_AVAILABLE
        cli_module.RICH_AVAILABLE = False
        console.print_warning("Warning")
        cli_module.RICH_AVAILABLE = original_rich
        console._console = original
    
    def test_console_fallback_print_info(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        original = console._console
        console._console = None
        import pyunidbg.cli as cli_module
        original_rich = cli_module.RICH_AVAILABLE
        cli_module.RICH_AVAILABLE = False
        console.print_info("Info")
        cli_module.RICH_AVAILABLE = original_rich
        console._console = original
    
    def test_console_fallback_print_tree(self, capsys):
        from pyunidbg.cli import Console_
        console = Console_()
        original = console._console
        console._console = None
        import pyunidbg.cli as cli_module
        original_rich = cli_module.RICH_AVAILABLE
        cli_module.RICH_AVAILABLE = False
        console.print_tree("Title", {"key": "value"})
        cli_module.RICH_AVAILABLE = original_rich
        console._console = original
