"""Tests for CLI module."""

import pytest
import sys
import json
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch, MagicMock

from pyunidbg.cli import (
    CLI,
    CLICommand,
    CLIContext,
    Console_,
    RunCommand,
    CallCommand,
    AnalyzeCommand,
    DebugCommand,
    InfoCommand,
    DisasmCommand,
    HookCommand,
    ExportCommand,
    ConfigCommand,
    VersionCommand,
    ScanCommand,
)


# ==================== Console Tests ====================

class TestConsole:
    """Test Console_ helper class."""
    
    def test_console_creation(self):
        """Test console can be created."""
        console = Console_()
        assert console is not None
    
    def test_print_basic(self, capsys):
        """Test basic print."""
        console = Console_()
        console.print("Hello World")
        # Output depends on Rich availability
    
    def test_print_error(self, capsys):
        """Test error printing."""
        console = Console_()
        console.print_error("Test error")
    
    def test_print_success(self, capsys):
        """Test success printing."""
        console = Console_()
        console.print_success("Test success")
    
    def test_print_warning(self, capsys):
        """Test warning printing."""
        console = Console_()
        console.print_warning("Test warning")
    
    def test_print_info(self, capsys):
        """Test info printing."""
        console = Console_()
        console.print_info("Test info")
    
    def test_print_json(self, capsys):
        """Test JSON printing."""
        console = Console_()
        console.print_json({"key": "value"})
    
    def test_print_table(self, capsys):
        """Test table printing."""
        console = Console_()
        console.print_table(
            "Test Table",
            ["Col1", "Col2"],
            [["a", "b"], ["c", "d"]]
        )
    
    def test_print_panel(self, capsys):
        """Test panel printing."""
        console = Console_()
        console.print_panel("Content", title="Title")
    
    def test_print_tree(self, capsys):
        """Test tree printing."""
        console = Console_()
        console.print_tree("Root", {"child1": "value1", "child2": {"nested": "value2"}})


# ==================== CLIContext Tests ====================

class TestCLIContext:
    """Test CLIContext class."""
    
    def test_context_creation(self):
        """Test context creation with defaults."""
        args = Mock()
        ctx = CLIContext(args=args)
        assert ctx.args == args
        assert ctx.verbose == False
        assert ctx.quiet == False
        assert ctx.output_format == "text"
    
    def test_context_with_verbose(self):
        """Test context with verbose flag."""
        args = Mock()
        ctx = CLIContext(args=args, verbose=True)
        assert ctx.verbose == True
    
    def test_context_with_config(self):
        """Test context with config."""
        args = Mock()
        config = {"key": "value"}
        ctx = CLIContext(args=args, config=config)
        assert ctx.config["key"] == "value"


# ==================== CLI Class Tests ====================

class TestCLI:
    """Test main CLI class."""
    
    def test_cli_creation(self):
        """Test CLI can be created."""
        cli = CLI()
        assert cli is not None
    
    def test_cli_has_commands(self):
        """Test CLI has registered commands."""
        cli = CLI()
        assert len(cli.commands) > 0
        assert "run" in cli.commands
        assert "info" in cli.commands
        assert "debug" in cli.commands
    
    def test_cli_has_aliases(self):
        """Test CLI has command aliases."""
        cli = CLI()
        assert "r" in cli.commands  # alias for run
        assert "i" in cli.commands  # alias for info
        assert "d" in cli.commands  # alias for debug
    
    def test_cli_parser_creation(self):
        """Test parser can be created."""
        cli = CLI()
        parser = cli.create_parser()
        assert parser is not None
    
    def test_cli_run_no_command(self):
        """Test CLI with no command shows help."""
        cli = CLI()
        result = cli.run([])
        assert result == 0
    
    def test_cli_unknown_command(self):
        """Test CLI with unknown command."""
        cli = CLI()
        # argparse calls sys.exit for unknown commands
        with pytest.raises(SystemExit) as exc_info:
            cli.run(["unknown_command_xyz"])
        assert exc_info.value.code != 0
    
    def test_cli_version_command(self):
        """Test version command."""
        cli = CLI()
        result = cli.run(["version"])
        assert result == 0
    
    def test_cli_version_json(self):
        """Test version command with JSON output."""
        cli = CLI()
        result = cli.run(["version", "--json"])
        assert result == 0
    
    def test_cli_verbose_flag(self):
        """Test verbose flag is parsed."""
        cli = CLI()
        parser = cli.create_parser()
        args = parser.parse_args(["-v", "version"])
        assert args.verbose == True
    
    def test_cli_quiet_flag(self):
        """Test quiet flag is parsed."""
        cli = CLI()
        parser = cli.create_parser()
        args = parser.parse_args(["-q", "version"])
        assert args.quiet == True


# ==================== Command Tests ====================

class TestRunCommand:
    """Test RunCommand."""
    
    def test_command_properties(self):
        """Test command has required properties."""
        cmd = RunCommand()
        assert cmd.name == "run"
        assert cmd.description
        assert "r" in cmd.aliases
    
    def test_add_arguments(self):
        """Test arguments are added."""
        import argparse
        cmd = RunCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        
        # Parse test args
        args = parser.parse_args(["test.so"])
        assert args.library == "test.so"
    
    def test_run_missing_library(self):
        """Test run with missing library."""
        cmd = RunCommand()
        args = Mock()
        args.library = "/nonexistent/library.so"
        args.arch = "arm64"
        args.verbose = False
        
        ctx = CLIContext(args=args, verbose=False)
        result = cmd.run(ctx)
        assert result == 1  # Error


class TestInfoCommand:
    """Test InfoCommand."""
    
    def test_command_properties(self):
        """Test command has required properties."""
        cmd = InfoCommand()
        assert cmd.name == "info"
        assert "i" in cmd.aliases
    
    def test_add_arguments(self):
        """Test arguments are added."""
        import argparse
        cmd = InfoCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        
        args = parser.parse_args(["test.so", "--symbols"])
        assert args.library == "test.so"
        assert args.symbols == True
    
    def test_run_missing_library(self):
        """Test info with missing library."""
        cmd = InfoCommand()
        args = Mock()
        args.library = "/nonexistent/library.so"
        args.verbose = False
        
        ctx = CLIContext(args=args, verbose=False)
        result = cmd.run(ctx)
        assert result == 1


class TestDebugCommand:
    """Test DebugCommand."""
    
    def test_command_properties(self):
        """Test command has required properties."""
        cmd = DebugCommand()
        assert cmd.name == "debug"
        assert "gdb" in cmd.aliases
    
    def test_add_arguments(self):
        """Test arguments are added."""
        import argparse
        cmd = DebugCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        
        args = parser.parse_args(["test.so", "--port", "5555"])
        assert args.library == "test.so"
        assert args.port == 5555


class TestAnalyzeCommand:
    """Test AnalyzeCommand."""
    
    def test_command_properties(self):
        """Test command has required properties."""
        cmd = AnalyzeCommand()
        assert cmd.name == "analyze"
        assert "a" in cmd.aliases
    
    def test_add_arguments(self):
        """Test arguments are added."""
        import argparse
        cmd = AnalyzeCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        
        args = parser.parse_args(["test.so", "--coverage", "--trace"])
        assert args.coverage == True
        assert args.trace == True


class TestDisasmCommand:
    """Test DisasmCommand."""
    
    def test_command_properties(self):
        """Test command has required properties."""
        cmd = DisasmCommand()
        assert cmd.name == "disasm"
        assert "dis" in cmd.aliases
    
    def test_add_arguments(self):
        """Test arguments are added."""
        import argparse
        cmd = DisasmCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        
        args = parser.parse_args(["test.so", "-f", "main", "-n", "50"])
        assert args.function == "main"
        assert args.count == 50


class TestHookCommand:
    """Test HookCommand."""
    
    def test_command_properties(self):
        """Test command has required properties."""
        cmd = HookCommand()
        assert cmd.name == "hook"
    
    def test_add_arguments(self):
        """Test arguments are added."""
        import argparse
        cmd = HookCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        
        args = parser.parse_args(["test.so", "-s", "hook.py"])
        assert args.script == "hook.py"


class TestExportCommand:
    """Test ExportCommand."""
    
    def test_command_properties(self):
        """Test command has required properties."""
        cmd = ExportCommand()
        assert cmd.name == "export"
        assert "e" in cmd.aliases
    
    def test_add_arguments(self):
        """Test arguments are added."""
        import argparse
        cmd = ExportCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        
        args = parser.parse_args(["test.so", "-o", "out.json", "--format", "html"])
        assert args.output == "out.json"
        assert args.format == "html"


class TestConfigCommand:
    """Test ConfigCommand."""
    
    def test_command_properties(self):
        """Test command has required properties."""
        cmd = ConfigCommand()
        assert cmd.name == "config"
    
    def test_add_arguments(self):
        """Test arguments are added."""
        import argparse
        cmd = ConfigCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        
        args = parser.parse_args(["--show"])
        assert args.show == True


class TestVersionCommand:
    """Test VersionCommand."""
    
    def test_command_properties(self):
        """Test command has required properties."""
        cmd = VersionCommand()
        assert cmd.name == "version"
        assert "v" in cmd.aliases
    
    def test_run_success(self):
        """Test version command runs successfully."""
        cmd = VersionCommand()
        args = Mock()
        args.json = False
        
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 0
    
    def test_run_json_output(self):
        """Test version command with JSON output."""
        cmd = VersionCommand()
        args = Mock()
        args.json = True
        
        ctx = CLIContext(args=args)
        result = cmd.run(ctx)
        assert result == 0


class TestCallCommand:
    """Test CallCommand."""
    
    def test_command_properties(self):
        """Test command has required properties."""
        cmd = CallCommand()
        assert cmd.name == "call"
        assert "c" in cmd.aliases
        assert "invoke" in cmd.aliases
    
    def test_add_arguments(self):
        """Test arguments are added."""
        import argparse
        cmd = CallCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        
        args = parser.parse_args(["test.so", "-f", "Java_com_test_fn", "--context"])
        assert args.library == "test.so"
        assert args.function == "Java_com_test_fn"
        assert args.context is True
    
    def test_add_arguments_with_output(self):
        """Test arguments with output flag."""
        import argparse
        cmd = CallCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        
        args = parser.parse_args(["test.so", "-f", "fn", "-o", "result.txt", "--raw"])
        assert args.output == "result.txt"
        assert args.raw is True
    
    def test_run_missing_library(self):
        """Test call with missing library."""
        cmd = CallCommand()
        args = Mock()
        args.library = "/nonexistent/library.so"
        args.function = "test_func"
        args.verbose = False
        
        ctx = CLIContext(args=args, verbose=False)
        result = cmd.run(ctx)
        assert result == 1
    
    def test_parse_arg_hex(self):
        """Test hex argument parsing."""
        cmd = CallCommand()
        assert cmd._parse_arg("0xff") == 255
    
    def test_parse_arg_int(self):
        """Test integer argument parsing."""
        cmd = CallCommand()
        assert cmd._parse_arg("42") == 42
        assert cmd._parse_arg("-5") == -5
    
    def test_parse_arg_bool(self):
        """Test boolean argument parsing."""
        cmd = CallCommand()
        assert cmd._parse_arg("true") is True
        assert cmd._parse_arg("false") is False
    
    def test_parse_arg_null(self):
        """Test null argument parsing."""
        cmd = CallCommand()
        assert cmd._parse_arg("null") is None
    
    def test_parse_arg_json_object(self):
        """Test JSON object argument parsing."""
        cmd = CallCommand()
        result = cmd._parse_arg('{"key":"val"}')
        assert result == {"key": "val"}
    
    def test_parse_arg_json_array(self):
        """Test JSON array argument parsing."""
        cmd = CallCommand()
        result = cmd._parse_arg('[1,2,3]')
        assert result == [1, 2, 3]
    
    def test_parse_arg_string(self):
        """Test plain string argument."""
        cmd = CallCommand()
        assert cmd._parse_arg("hello") == "hello"


class TestScanCommand:
    """Test ScanCommand."""
    
    def test_command_properties(self):
        """Test command has required properties."""
        cmd = ScanCommand()
        assert cmd.name == "scan"
        assert "s" in cmd.aliases
        assert "functions" in cmd.aliases
        assert "funcs" in cmd.aliases
    
    def test_add_arguments(self):
        """Test arguments are added."""
        import argparse
        cmd = ScanCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        
        args = parser.parse_args(["test.so", "--jni", "--exports"])
        assert args.library == "test.so"
        assert args.jni is True
        assert args.exports is True
    
    def test_add_arguments_advanced(self):
        """Test advanced arguments."""
        import argparse
        cmd = ScanCommand()
        parser = argparse.ArgumentParser()
        cmd.add_arguments(parser)
        
        args = parser.parse_args([
            "test.so", "--demangle", "--with-address",
            "--json", "--sort", "address", "--limit", "10",
        ])
        assert args.demangle is True
        assert args.with_address is True
        assert args.json is True
        assert args.sort == "address"
        assert args.limit == 10
    
    def test_run_missing_library(self):
        """Test scan with missing library."""
        cmd = ScanCommand()
        args = Mock()
        args.library = "/nonexistent/library.so"
        args.verbose = False
        
        ctx = CLIContext(args=args, verbose=False)
        result = cmd.run(ctx)
        assert result == 1
    
    def test_jni_type_mappings(self):
        """Test JNI type mapping table is populated."""
        cmd = ScanCommand()
        assert 'I' in cmd.JNI_TYPES
        assert cmd.JNI_TYPES['I'] == ('jint', 'int')
        assert cmd.JNI_TYPES['Z'] == ('jboolean', 'boolean')
    
    def test_build_jni_name(self):
        """Test JNI name building."""
        cmd = ScanCommand()
        result = cmd._build_jni_name("com.example.MyClass", "doStuff")
        assert result == "Java_com_example_MyClass_doStuff"
    
    def test_parse_jni_descriptor(self):
        """Test JNI descriptor parsing."""
        cmd = ScanCommand()
        args = cmd._parse_jni_descriptor("(ILjava/lang/String;)V")
        assert len(args) == 2
        assert args[0]['type'] == 'jint'
        assert args[1]['type'] == 'jstring'
    
    def test_parse_return_type(self):
        """Test return type parsing from descriptor."""
        cmd = ScanCommand()
        assert cmd._parse_return_type("(I)V") == "void"
        assert cmd._parse_return_type("(I)I") == "jint"
        assert cmd._parse_return_type("(I)Ljava/lang/String;") == "jstring"
    
    def test_get_known_signature(self):
        """Test known libc signatures."""
        cmd = ScanCommand()
        sig = cmd._get_known_signature("malloc")
        assert sig is not None
        assert sig['return_type'] == 'void*'
        
        assert cmd._get_known_signature("unknown_xyz") is None
    
    def test_demangle_cpp_returns_none_for_non_mangled(self):
        """Test demangler returns None for normal names."""
        cmd = ScanCommand()
        result = cmd._demangle_cpp("normal_function")
        assert result is None


# ==================== Integration Tests ====================

class TestCLIIntegration:
    """Integration tests for CLI."""
    
    def test_help_all_commands(self):
        """Test help works for all commands."""
        cli = CLI()
        
        for cmd_name in ["run", "info", "debug", "analyze", "disasm", "config", "version"]:
            # argparse calls sys.exit(0) after printing help
            with pytest.raises(SystemExit) as exc_info:
                cli.run([cmd_name, "--help"])
            # Help returns 0 and exits
            assert exc_info.value.code == 0
    
    def test_command_chain(self):
        """Test running multiple commands."""
        cli = CLI()
        
        # Version should work
        result = cli.run(["version"])
        assert result == 0
    
    def test_no_color_flag(self):
        """Test --no-color flag."""
        cli = CLI()
        parser = cli.create_parser()
        args = parser.parse_args(["--no-color", "version"])
        assert args.no_color == True
