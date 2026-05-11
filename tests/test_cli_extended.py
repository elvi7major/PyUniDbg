"""Comprehensive tests for pyunidbg.cli module - Extended."""

import pytest
import sys
from unittest.mock import MagicMock, patch, PropertyMock
import argparse


class TestCLICommandsExtended:
    """Extended tests for CLI commands."""
    
    def test_run_command_with_verbose(self):
        from pyunidbg.cli import RunCommand, CLIContext
        cmd = RunCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        args = parser.parse_args(["nonexistent.so", "--trace"])
        ctx = CLIContext(args=args, verbose=True)
        result = cmd.run(ctx)
        assert result == 1  # Library not found
    
    def test_analyze_command_format_drcov(self):
        from pyunidbg.cli import AnalyzeCommand
        cmd = AnalyzeCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        args = parser.parse_args(["test.so", "--format", "drcov"])
        assert args.format == "drcov"
    
    def test_analyze_command_format_lcov(self):
        from pyunidbg.cli import AnalyzeCommand
        cmd = AnalyzeCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        args = parser.parse_args(["test.so", "--format", "lcov"])
        assert args.format == "lcov"
    
    def test_analyze_command_format_html(self):
        from pyunidbg.cli import AnalyzeCommand
        cmd = AnalyzeCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        args = parser.parse_args(["test.so", "--format", "html"])
        assert args.format == "html"
    
    def test_debug_command_default_port(self):
        from pyunidbg.cli import DebugCommand
        cmd = DebugCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        args = parser.parse_args(["test.so"])
        assert args.port == 1234
    
    def test_debug_command_default_host(self):
        from pyunidbg.cli import DebugCommand
        cmd = DebugCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        args = parser.parse_args(["test.so"])
        assert args.host == "localhost"
    
    def test_disasm_command_default_count(self):
        from pyunidbg.cli import DisasmCommand
        cmd = DisasmCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        args = parser.parse_args(["test.so"])
        assert args.count == 20
    
    def test_disasm_command_default_syntax(self):
        from pyunidbg.cli import DisasmCommand
        cmd = DisasmCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        args = parser.parse_args(["test.so"])
        assert args.syntax == "intel"
    
    def test_export_command_default_format(self):
        from pyunidbg.cli import ExportCommand
        cmd = ExportCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        args = parser.parse_args(["test.so", "-o", "out.json"])
        assert args.format == "json"
    
    def test_export_command_default_type(self):
        from pyunidbg.cli import ExportCommand
        cmd = ExportCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        args = parser.parse_args(["test.so", "-o", "out.json"])
        assert args.type == "info"
    
    def test_run_command_default_arch(self):
        from pyunidbg.cli import RunCommand
        cmd = RunCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        args = parser.parse_args(["test.so"])
        assert args.arch == "arm64"
    
    def test_run_command_default_api_level(self):
        from pyunidbg.cli import RunCommand
        cmd = RunCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        args = parser.parse_args(["test.so"])
        assert args.api_level == 29
    
    def test_run_command_timeout(self):
        from pyunidbg.cli import RunCommand
        cmd = RunCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        args = parser.parse_args(["test.so", "--timeout", "60"])
        assert args.timeout == 60


class TestCLIParserCreation:
    """Tests for CLI parser creation."""
    
    def test_parser_prog_name(self):
        from pyunidbg.cli import CLI
        cli = CLI()
        parser = cli.create_parser()
        assert parser.prog == "pyunidbg"
    
    def test_parser_verbose_option(self):
        from pyunidbg.cli import CLI
        cli = CLI()
        parser = cli.create_parser()
        args = parser.parse_args(["-v", "version"])
        assert args.verbose is True
    
    def test_parser_quiet_option(self):
        from pyunidbg.cli import CLI
        cli = CLI()
        parser = cli.create_parser()
        args = parser.parse_args(["-q", "version"])
        assert args.quiet is True
    
    def test_parser_no_color_option(self):
        from pyunidbg.cli import CLI
        cli = CLI()
        parser = cli.create_parser()
        args = parser.parse_args(["--no-color", "version"])
        assert args.no_color is True


class TestConsoleRichAvailable:
    """Tests for Console_ when Rich is available."""
    
    def test_add_tree_items_dict(self):
        from pyunidbg.cli import Console_, RICH_AVAILABLE
        if RICH_AVAILABLE:
            from rich.tree import Tree
            console = Console_()
            tree = Tree("Root")
            console._add_tree_items(tree, {"key": "value"})
    
    def test_add_tree_items_nested_dict(self):
        from pyunidbg.cli import Console_, RICH_AVAILABLE
        if RICH_AVAILABLE:
            from rich.tree import Tree
            console = Console_()
            tree = Tree("Root")
            console._add_tree_items(tree, {"parent": {"child": "value"}})
    
    def test_add_tree_items_list(self):
        from pyunidbg.cli import Console_, RICH_AVAILABLE
        if RICH_AVAILABLE:
            from rich.tree import Tree
            console = Console_()
            tree = Tree("Root")
            console._add_tree_items(tree, {"items": ["a", "b"]})
    
    def test_add_tree_items_list_of_dicts(self):
        from pyunidbg.cli import Console_, RICH_AVAILABLE
        if RICH_AVAILABLE:
            from rich.tree import Tree
            console = Console_()
            tree = Tree("Root")
            console._add_tree_items(tree, {"items": [{"a": 1}]})


class TestHookCommandScriptNotFound:
    """Tests for HookCommand with missing script."""
    
    def test_hook_script_not_found(self, tmp_path):
        from pyunidbg.cli import HookCommand, CLIContext
        import os
        
        # Create a temporary library file
        lib_path = tmp_path / "test.so"
        lib_path.write_bytes(b"ELF")
        
        cmd = HookCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        args = parser.parse_args([str(lib_path), "-s", "nonexistent_script.py"])
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 1


class TestConfigCommandRun:
    """Tests for ConfigCommand run method."""
    
    def test_config_path_option(self):
        from pyunidbg.cli import ConfigCommand, CLIContext
        cmd = ConfigCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        args = parser.parse_args(["--path"])
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 0
    
    def test_config_set_invalid_format(self):
        from pyunidbg.cli import ConfigCommand, CLIContext
        cmd = ConfigCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        args = parser.parse_args(["--set", "invalid_no_equals"])
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 1


class TestCLIContextVerboseQuiet:
    """Tests for CLIContext with verbose and quiet settings."""
    
    def test_context_verbose_logging(self):
        from pyunidbg.cli import CLIContext
        args = argparse.Namespace()
        ctx = CLIContext(args=args, verbose=True)
        assert ctx.verbose is True
        assert ctx.logger is not None
    
    def test_context_quiet_logging(self):
        from pyunidbg.cli import CLIContext
        args = argparse.Namespace()
        ctx = CLIContext(args=args, quiet=True)
        assert ctx.quiet is True
        assert ctx.logger is not None


class TestCLICommandInheritance:
    """Tests for CLICommand subclass properties."""
    
    def test_all_commands_have_name(self):
        from pyunidbg.cli import (
            RunCommand, AnalyzeCommand, DebugCommand, InfoCommand,
            DisasmCommand, HookCommand, ExportCommand, ConfigCommand, VersionCommand
        )
        
        commands = [
            RunCommand(), AnalyzeCommand(), DebugCommand(), InfoCommand(),
            DisasmCommand(), HookCommand(), ExportCommand(), ConfigCommand(),
            VersionCommand()
        ]
        
        for cmd in commands:
            assert cmd.name != ""
            assert cmd.description != ""
    
    def test_all_commands_inherit_clicommand(self):
        from pyunidbg.cli import (
            CLICommand, RunCommand, AnalyzeCommand, DebugCommand, InfoCommand,
            DisasmCommand, HookCommand, ExportCommand, ConfigCommand, VersionCommand
        )
        
        commands = [
            RunCommand(), AnalyzeCommand(), DebugCommand(), InfoCommand(),
            DisasmCommand(), HookCommand(), ExportCommand(), ConfigCommand(),
            VersionCommand()
        ]
        
        for cmd in commands:
            assert isinstance(cmd, CLICommand)


class TestCLIRunWithArgs:
    """Tests for CLI.run with various arguments."""
    
    def test_run_with_verbose(self):
        from pyunidbg.cli import CLI
        cli = CLI()
        # Version command should work with verbose
        result = cli.run(["-v", "version"])
        assert result == 0
    
    def test_run_with_quiet(self):
        from pyunidbg.cli import CLI
        cli = CLI()
        result = cli.run(["-q", "version"])
        assert result == 0


class TestConsolePrintMethods:
    """Additional tests for Console_ print methods."""
    
    def test_print_table_empty_rows(self):
        from pyunidbg.cli import Console_
        console = Console_()
        # Should not raise
        console.print_table("Title", ["Col1", "Col2"], [])
    
    def test_print_panel_empty_title(self):
        from pyunidbg.cli import Console_
        console = Console_()
        # Should not raise
        console.print_panel("Content")
    
    def test_print_tree_empty_dict(self):
        from pyunidbg.cli import Console_
        console = Console_()
        # Should not raise
        console.print_tree("Empty Tree", {})
