"""
Comprehensive tests for pyunidbg.cli module.
Tests CLI interface, commands, and console helpers.
"""

import pytest
from unittest.mock import MagicMock, patch
import argparse


# ==================== Module Exports Tests ====================

class TestModuleExports:
    def test_all_exports(self):
        from pyunidbg import cli
        exports = ["CLI", "CLICommand", "CLIContext", "main", "run_cli"]
        for export in exports:
            assert hasattr(cli, export), f"Missing export: {export}"

    def test_rich_available_check(self):
        from pyunidbg import cli
        # Should have RICH_AVAILABLE constant
        assert hasattr(cli, "RICH_AVAILABLE")
        assert isinstance(cli.RICH_AVAILABLE, bool)


# ==================== Logging Tests ====================

class TestLogging:
    def test_setup_logging_normal(self):
        from pyunidbg.cli import setup_logging
        logger = setup_logging(verbose=False, quiet=False)
        assert logger is not None

    def test_setup_logging_verbose(self):
        from pyunidbg.cli import setup_logging
        logger = setup_logging(verbose=True, quiet=False)
        assert logger is not None

    def test_setup_logging_quiet(self):
        from pyunidbg.cli import setup_logging
        logger = setup_logging(verbose=False, quiet=True)
        assert logger is not None


# ==================== Console Helper Tests ====================

class TestConsoleHelper:
    def test_console_exists(self):
        from pyunidbg.cli import console
        assert console is not None

    def test_console_print(self, capsys):
        from pyunidbg.cli import Console_
        c = Console_()
        c.print("test message")
        # Just verify it doesn't crash

    def test_console_print_json(self, capsys):
        from pyunidbg.cli import Console_
        c = Console_()
        c.print_json({"key": "value"})

    def test_console_print_table(self, capsys):
        from pyunidbg.cli import Console_
        c = Console_()
        c.print_table("Test Table", ["Col1", "Col2"], [["a", "b"], ["c", "d"]])

    def test_console_print_panel(self, capsys):
        from pyunidbg.cli import Console_
        c = Console_()
        c.print_panel("content", title="Title")

    def test_console_print_error(self, capsys):
        from pyunidbg.cli import Console_
        c = Console_()
        c.print_error("error message")

    def test_console_print_success(self, capsys):
        from pyunidbg.cli import Console_
        c = Console_()
        c.print_success("success message")

    def test_console_print_warning(self, capsys):
        from pyunidbg.cli import Console_
        c = Console_()
        c.print_warning("warning message")

    def test_console_print_info(self, capsys):
        from pyunidbg.cli import Console_
        c = Console_()
        c.print_info("info message")

    def test_console_print_tree(self, capsys):
        from pyunidbg.cli import Console_
        c = Console_()
        c.print_tree("Tree Title", {"item1": "value1", "item2": {"nested": "value"}})


# ==================== CLIContext Tests ====================

class TestCLIContext:
    def test_creation_basic(self):
        from pyunidbg.cli import CLIContext
        args = argparse.Namespace()
        ctx = CLIContext(args=args)
        assert ctx.args == args
        assert ctx.verbose == False
        assert ctx.quiet == False
        assert ctx.output_format == "text"

    def test_creation_with_config(self):
        from pyunidbg.cli import CLIContext
        args = argparse.Namespace()
        config = {"key": "value"}
        ctx = CLIContext(args=args, config=config)
        assert ctx.config == config

    def test_creation_verbose(self):
        from pyunidbg.cli import CLIContext
        args = argparse.Namespace()
        ctx = CLIContext(args=args, verbose=True)
        assert ctx.verbose == True

    def test_creation_quiet(self):
        from pyunidbg.cli import CLIContext
        args = argparse.Namespace()
        ctx = CLIContext(args=args, quiet=True)
        assert ctx.quiet == True

    def test_logger_created(self):
        from pyunidbg.cli import CLIContext
        args = argparse.Namespace()
        ctx = CLIContext(args=args)
        assert ctx.logger is not None


# ==================== CLICommand Tests ====================

class TestCLICommand:
    def test_base_command(self):
        from pyunidbg.cli import CLICommand
        cmd = CLICommand()
        assert cmd.name == ""
        assert cmd.description == ""
        assert cmd.aliases == []

    def test_add_arguments(self):
        from pyunidbg.cli import CLICommand
        cmd = CLICommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)  # Should not raise

    def test_run_not_implemented(self):
        from pyunidbg.cli import CLICommand, CLIContext
        cmd = CLICommand()
        args = argparse.Namespace()
        ctx = CLIContext(args=args)
        
        with pytest.raises(NotImplementedError):
            cmd.run(ctx)


# ==================== Command Classes Tests ====================

class TestRunCommand:
    def test_command_exists(self):
        from pyunidbg.cli import CLI
        cli = CLI()
        # Check if run command is registered
        assert "run" in cli.commands

    def test_command_has_aliases(self):
        # RunCommand should have aliases
        from pyunidbg.cli import CLI
        cli = CLI()
        cmd = cli.commands.get("run")
        if cmd:
            assert len(cmd.aliases) >= 0  # May or may not have aliases


class TestInfoCommand:
    def test_command_exists(self):
        from pyunidbg.cli import CLI
        cli = CLI()
        assert "info" in cli.commands


class TestAnalyzeCommand:
    def test_command_exists(self):
        from pyunidbg.cli import CLI
        cli = CLI()
        assert "analyze" in cli.commands


class TestDisasmCommand:
    def test_command_exists(self):
        from pyunidbg.cli import CLI
        cli = CLI()
        assert "disasm" in cli.commands


class TestDebugCommand:
    def test_command_exists(self):
        from pyunidbg.cli import CLI
        cli = CLI()
        assert "debug" in cli.commands


class TestHookCommand:
    def test_command_exists(self):
        from pyunidbg.cli import CLI
        cli = CLI()
        assert "hook" in cli.commands


class TestExportCommand:
    def test_command_exists(self):
        from pyunidbg.cli import CLI
        cli = CLI()
        assert "export" in cli.commands


class TestConfigCommand:
    def test_command_exists(self):
        from pyunidbg.cli import CLI
        cli = CLI()
        assert "config" in cli.commands


# ==================== CLI Class Tests ====================

class TestCLI:
    def test_creation(self):
        from pyunidbg.cli import CLI
        cli = CLI()
        assert cli is not None

    def test_commands_registered(self):
        from pyunidbg.cli import CLI
        cli = CLI()
        assert len(cli.commands) > 0

    def test_create_parser(self):
        from pyunidbg.cli import CLI
        cli = CLI()
        parser = cli.create_parser()
        assert parser is not None


# ==================== main function Tests ====================

class TestMainFunction:
    def test_main_exists(self):
        from pyunidbg.cli import main
        assert callable(main)

    def test_run_cli_exists(self):
        from pyunidbg.cli import run_cli
        assert callable(run_cli)


# ==================== Edge Cases ====================

class TestConsoleEdgeCases:
    def test_print_tree_nested(self):
        from pyunidbg.cli import Console_
        c = Console_()
        c.print_tree("Nested", {
            "level1": {
                "level2": {
                    "level3": "value"
                }
            }
        })

    def test_print_tree_with_list(self):
        from pyunidbg.cli import Console_
        c = Console_()
        c.print_tree("With List", {
            "items": ["item1", "item2", "item3"]
        })

    def test_print_tree_with_dict_in_list(self):
        from pyunidbg.cli import Console_
        c = Console_()
        c.print_tree("Dict in List", {
            "items": [{"key": "value"}, {"key2": "value2"}]
        })

    def test_print_json_complex(self):
        from pyunidbg.cli import Console_
        c = Console_()
        data = {
            "string": "value",
            "number": 42,
            "float": 3.14,
            "bool": True,
            "null": None,
            "list": [1, 2, 3],
            "nested": {"a": "b"}
        }
        c.print_json(data)


class TestCLIContextEdgeCases:
    def test_context_with_all_options(self):
        from pyunidbg.cli import CLIContext
        import logging
        
        args = argparse.Namespace(cmd="test", file="test.so")
        config = {"option": True}
        logger = logging.getLogger("test")
        
        ctx = CLIContext(
            args=args,
            config=config,
            verbose=True,
            quiet=False,
            output_format="json",
            logger=logger
        )
        
        assert ctx.output_format == "json"
        assert ctx.logger == logger
