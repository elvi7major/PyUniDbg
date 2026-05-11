"""
Tests for ScriptEngine module - Main scripting entry point.

Tests cover:
- ScriptEngine initialization
- Script creation
- Script file loading
- Direct script execution
- API exposure
- Convenience methods
- Helper functions
"""

import pytest
from unittest.mock import Mock, MagicMock, patch, mock_open
from pathlib import Path
import tempfile
import os

from pyunidbg.scripting.script_engine import (
    ScriptEngine,
    create_engine,
)
from pyunidbg.scripting.script import Script, ScriptRuntime
from pyunidbg.scripting.native_pointer import NativePointer


# =============================================================================
# ScriptEngine Initialization Tests
# =============================================================================

class TestScriptEngineInit:
    """Tests for ScriptEngine initialization."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = MagicMock()
        emu.memory = MagicMock()
        emu.memory.read = MagicMock(return_value=b'\x00' * 100)
        return emu
    
    def test_init_creates_engine(self, mock_emulator):
        """Test engine can be instantiated."""
        engine = ScriptEngine(mock_emulator)
        
        assert engine is not None
        assert engine._emulator is mock_emulator
    
    def test_init_scripts_empty(self, mock_emulator):
        """Test scripts list starts empty."""
        engine = ScriptEngine(mock_emulator)
        
        assert engine._scripts == []
    
    def test_init_exposes_memory_api(self, mock_emulator):
        """Test Memory API is exposed."""
        engine = ScriptEngine(mock_emulator)
        
        assert hasattr(engine, 'Memory')
        assert engine.Memory is not None
    
    def test_init_exposes_interceptor_api(self, mock_emulator):
        """Test Interceptor API is exposed."""
        engine = ScriptEngine(mock_emulator)
        
        assert hasattr(engine, 'Interceptor')
    
    def test_init_exposes_module_api(self, mock_emulator):
        """Test Module API is exposed."""
        engine = ScriptEngine(mock_emulator)
        
        assert hasattr(engine, 'Module')
    
    def test_init_exposes_process_api(self, mock_emulator):
        """Test Process API is exposed."""
        engine = ScriptEngine(mock_emulator)
        
        assert hasattr(engine, 'Process')
    
    def test_init_exposes_native_pointer(self, mock_emulator):
        """Test NativePointer is exposed."""
        engine = ScriptEngine(mock_emulator)
        
        assert hasattr(engine, 'NativePointer')
    
    def test_init_exposes_native_function(self, mock_emulator):
        """Test NativeFunction is exposed."""
        engine = ScriptEngine(mock_emulator)
        
        assert hasattr(engine, 'NativeFunction')
    
    def test_init_exposes_api_resolver(self, mock_emulator):
        """Test ApiResolver is exposed."""
        engine = ScriptEngine(mock_emulator)
        
        assert hasattr(engine, 'ApiResolver')
    
    def test_init_exposes_instruction(self, mock_emulator):
        """Test Instruction is exposed."""
        engine = ScriptEngine(mock_emulator)
        
        assert hasattr(engine, 'Instruction')
    
    def test_init_exposes_stalker(self, mock_emulator):
        """Test Stalker is exposed."""
        engine = ScriptEngine(mock_emulator)
        
        assert hasattr(engine, 'Stalker')
    
    def test_init_exposes_java(self, mock_emulator):
        """Test Java is exposed."""
        engine = ScriptEngine(mock_emulator)
        
        assert hasattr(engine, 'Java')


# =============================================================================
# Script Creation Tests
# =============================================================================

class TestScriptCreation:
    """Tests for script creation methods."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    @pytest.fixture
    def engine(self, mock_emulator):
        """Create a script engine."""
        return ScriptEngine(mock_emulator)
    
    def test_create_script_returns_script(self, engine):
        """Test create_script returns Script instance."""
        script = engine.create_script("x = 1")
        
        assert isinstance(script, Script)
    
    def test_create_script_adds_to_list(self, engine):
        """Test create_script adds script to internal list."""
        script = engine.create_script("x = 1")
        
        assert script in engine._scripts
    
    def test_create_script_with_runtime(self, engine):
        """Test create_script with specific runtime."""
        script = engine.create_script("x = 1", runtime="python")
        
        assert script._runtime == ScriptRuntime.PYTHON
    
    def test_create_script_with_runtime_enum(self, engine):
        """Test create_script with ScriptRuntime enum."""
        script = engine.create_script("x = 1", runtime=ScriptRuntime.PYTHON)
        
        assert script._runtime == ScriptRuntime.PYTHON
    
    def test_create_script_with_name(self, engine):
        """Test create_script with custom name."""
        script = engine.create_script("x = 1", name="my_script")
        
        assert script._name == "my_script"
    
    def test_create_script_default_name(self, engine):
        """Test create_script default name."""
        script = engine.create_script("x = 1")
        
        assert script._name == "script"
    
    def test_create_multiple_scripts(self, engine):
        """Test creating multiple scripts."""
        script1 = engine.create_script("x = 1", name="s1")
        script2 = engine.create_script("y = 2", name="s2")
        script3 = engine.create_script("z = 3", name="s3")
        
        assert len(engine._scripts) == 3
        assert script1 in engine._scripts
        assert script2 in engine._scripts
        assert script3 in engine._scripts


# =============================================================================
# Script File Loading Tests
# =============================================================================

class TestScriptFileLoading:
    """Tests for loading scripts from files."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    @pytest.fixture
    def engine(self, mock_emulator):
        """Create a script engine."""
        return ScriptEngine(mock_emulator)
    
    def test_create_script_from_file_with_string_path(self, engine):
        """Test loading script from string path."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write("x = 1")
            f.flush()
            path = f.name
        
        try:
            script = engine.create_script_from_file(path)
            assert isinstance(script, Script)
            assert script._source == "x = 1"
        finally:
            os.unlink(path)
    
    def test_create_script_from_file_with_path_object(self, engine):
        """Test loading script from Path object."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write("y = 2")
            f.flush()
            path = Path(f.name)
        
        try:
            script = engine.create_script_from_file(path)
            assert script._source == "y = 2"
        finally:
            os.unlink(path)
    
    def test_create_script_from_file_uses_filename(self, engine):
        """Test script name defaults to filename."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False,
                                         prefix='test_script_') as f:
            f.write("z = 3")
            f.flush()
            path = f.name
        
        try:
            script = engine.create_script_from_file(path)
            # Name should be stem (filename without extension)
            assert script._name == Path(path).stem
        finally:
            os.unlink(path)
    
    def test_create_script_from_file_with_custom_name(self, engine):
        """Test loading script with custom name."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write("x = 1")
            f.flush()
            path = f.name
        
        try:
            script = engine.create_script_from_file(path, name="custom_name")
            assert script._name == "custom_name"
        finally:
            os.unlink(path)
    
    def test_create_script_from_file_not_found(self, engine):
        """Test FileNotFoundError for missing file."""
        with pytest.raises(FileNotFoundError) as exc_info:
            engine.create_script_from_file("/nonexistent/path/script.js")
        
        assert "Script not found" in str(exc_info.value)
    
    def test_create_script_from_file_with_runtime(self, engine):
        """Test loading script with specific runtime."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write("x = 1")
            f.flush()
            path = f.name
        
        try:
            script = engine.create_script_from_file(path, runtime="python")
            assert script._runtime == ScriptRuntime.PYTHON
        finally:
            os.unlink(path)


# =============================================================================
# Script Execution Tests
# =============================================================================

class TestScriptExecution:
    """Tests for running scripts directly."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    @pytest.fixture
    def engine(self, mock_emulator):
        """Create a script engine."""
        return ScriptEngine(mock_emulator)
    
    def test_run_creates_and_loads_script(self, engine):
        """Test run() creates and loads script."""
        engine.run("x = 1")
        
        assert len(engine._scripts) == 1
        assert engine._scripts[0]._loaded
    
    def test_run_returns_exports(self, engine):
        """Test run() returns script exports."""
        result = engine.run("x = 1")
        
        # Exports may be empty, but should return dict
        assert isinstance(result, dict)
    
    def test_run_uses_inline_name(self, engine):
        """Test run() uses 'inline' as script name."""
        engine.run("x = 1")
        
        assert engine._scripts[0]._name == "inline"
    
    def test_run_default_python_runtime(self, engine):
        """Test run() defaults to Python runtime."""
        engine.run("x = 1")
        
        assert engine._scripts[0]._runtime == ScriptRuntime.PYTHON
    
    def test_run_with_runtime(self, engine):
        """Test run() with specific runtime."""
        engine.run("x = 1", runtime="python")
        
        assert engine._scripts[0]._runtime == ScriptRuntime.PYTHON


class TestScriptFileExecution:
    """Tests for running script files."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    @pytest.fixture
    def engine(self, mock_emulator):
        """Create a script engine."""
        return ScriptEngine(mock_emulator)
    
    def test_run_file_loads_and_executes(self, engine):
        """Test run_file loads and executes script."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            # Use Python indicator to force Python runtime
            f.write("def test(): pass\nx = 1")
            f.flush()
            path = f.name
        
        try:
            result = engine.run_file(path)
            assert len(engine._scripts) == 1
            assert engine._scripts[0]._loaded
        finally:
            os.unlink(path)
    
    def test_run_file_returns_exports(self, engine):
        """Test run_file returns exports."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            # Use Python indicator to force Python runtime
            f.write("def test(): pass\nx = 1")
            f.flush()
            path = f.name
        
        try:
            result = engine.run_file(path)
            assert isinstance(result, dict)
        finally:
            os.unlink(path)


# =============================================================================
# Unload All Tests
# =============================================================================

class TestUnloadAll:
    """Tests for unloading all scripts."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    @pytest.fixture
    def engine(self, mock_emulator):
        """Create a script engine."""
        return ScriptEngine(mock_emulator)
    
    def test_unload_all_clears_scripts(self, engine):
        """Test unload_all clears script list."""
        engine.run("x = 1")
        engine.run("y = 2")
        
        assert len(engine._scripts) == 2
        
        engine.unload_all()
        
        assert len(engine._scripts) == 0
    
    def test_unload_all_unloads_scripts(self, engine):
        """Test unload_all calls unload on each script."""
        # Use Python runtime explicitly since "x = 1" defaults to JS
        script1 = engine.create_script("x = 1", runtime="python")
        script2 = engine.create_script("y = 2", runtime="python")
        script1.load()
        script2.load()
        
        engine.unload_all()
        
        assert script1._loaded is False
        assert script2._loaded is False
    
    def test_unload_all_empty(self, engine):
        """Test unload_all on empty engine."""
        engine.unload_all()  # Should not raise
        
        assert engine._scripts == []


# =============================================================================
# Convenience Method Tests
# =============================================================================

class TestPtrMethod:
    """Tests for ptr() convenience method."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    @pytest.fixture
    def engine(self, mock_emulator):
        """Create a script engine."""
        return ScriptEngine(mock_emulator)
    
    def test_ptr_with_int(self, engine):
        """Test ptr() with integer address."""
        ptr = engine.ptr(0x1000)
        
        assert isinstance(ptr, NativePointer)
        assert ptr.address == 0x1000
    
    def test_ptr_with_hex_string(self, engine):
        """Test ptr() with hex string."""
        ptr = engine.ptr("0x2000")
        
        assert isinstance(ptr, NativePointer)
        assert ptr.address == 0x2000
    
    def test_ptr_with_zero(self, engine):
        """Test ptr() with zero (NULL)."""
        ptr = engine.ptr(0)
        
        assert ptr.address == 0


class TestAttachMethod:
    """Tests for attach() convenience method."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    @pytest.fixture
    def engine(self, mock_emulator):
        """Create a script engine."""
        return ScriptEngine(mock_emulator)
    
    def test_attach_with_int_address(self, engine):
        """Test attach() with integer address."""
        on_enter = Mock()
        
        # Mock Interceptor.attach
        with patch.object(engine.Interceptor, 'attach') as mock_attach:
            engine.attach(0x1000, on_enter=on_enter)
            mock_attach.assert_called_once()
    
    def test_attach_with_native_pointer(self, engine):
        """Test attach() with NativePointer."""
        ptr = NativePointer(0x2000)
        on_enter = Mock()
        
        with patch.object(engine.Interceptor, 'attach') as mock_attach:
            engine.attach(ptr, on_enter=on_enter)
            mock_attach.assert_called_once()
    
    def test_attach_with_string_module_export(self, engine):
        """Test attach() with 'module!export' string."""
        on_enter = Mock()
        
        with patch.object(engine.Module, 'findExportByName', return_value=NativePointer(0x3000)):
            with patch.object(engine.Interceptor, 'attach') as mock_attach:
                engine.attach("libc.so!open", on_enter=on_enter)
                mock_attach.assert_called_once()
    
    def test_attach_with_export_name_only(self, engine):
        """Test attach() with just export name."""
        on_enter = Mock()
        
        with patch.object(engine.Module, 'findExportByName', return_value=NativePointer(0x4000)):
            with patch.object(engine.Interceptor, 'attach') as mock_attach:
                engine.attach("strlen", on_enter=on_enter)
                # Should call with module=None
                engine.Module.findExportByName.assert_called_with(None, "strlen")
    
    def test_attach_export_not_found(self, engine):
        """Test attach() raises when export not found."""
        with patch.object(engine.Module, 'findExportByName', return_value=None):
            with pytest.raises(ValueError) as exc_info:
                engine.attach("nonexistent!func")
            
            assert "Export not found" in str(exc_info.value)


class TestReplaceMethod:
    """Tests for replace() convenience method."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    @pytest.fixture
    def engine(self, mock_emulator):
        """Create a script engine."""
        return ScriptEngine(mock_emulator)
    
    def test_replace_with_int_address(self, engine):
        """Test replace() with integer address."""
        replacement = Mock()
        
        with patch.object(engine.Interceptor, 'replace') as mock_replace:
            engine.replace(0x1000, replacement)
            mock_replace.assert_called_once()
    
    def test_replace_with_string(self, engine):
        """Test replace() with 'module!export' string."""
        replacement = Mock()
        
        with patch.object(engine.Module, 'findExportByName', return_value=NativePointer(0x2000)):
            with patch.object(engine.Interceptor, 'replace') as mock_replace:
                engine.replace("libc.so!malloc", replacement)
                mock_replace.assert_called_once()
    
    def test_replace_export_not_found(self, engine):
        """Test replace() raises when export not found."""
        with patch.object(engine.Module, 'findExportByName', return_value=None):
            with pytest.raises(ValueError) as exc_info:
                engine.replace("nonexistent!func", Mock())
            
            assert "Export not found" in str(exc_info.value)


class TestFindExportMethod:
    """Tests for find_export() convenience method."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    @pytest.fixture
    def engine(self, mock_emulator):
        """Create a script engine."""
        return ScriptEngine(mock_emulator)
    
    def test_find_export_with_module(self, engine):
        """Test find_export() with module name."""
        with patch.object(engine.Module, 'findExportByName', return_value=NativePointer(0x1000)):
            result = engine.find_export("libc.so", "strlen")
            
            engine.Module.findExportByName.assert_called_with("libc.so", "strlen")
    
    def test_find_export_without_module(self, engine):
        """Test find_export() without module name."""
        with patch.object(engine.Module, 'findExportByName', return_value=NativePointer(0x2000)):
            result = engine.find_export(None, "malloc")
            
            engine.Module.findExportByName.assert_called_with(None, "malloc")


# =============================================================================
# Memory Convenience Methods Tests
# =============================================================================

class TestMemoryConvenienceMethods:
    """Tests for memory convenience methods."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    @pytest.fixture
    def engine(self, mock_emulator):
        """Create a script engine."""
        return ScriptEngine(mock_emulator)
    
    def test_read_utf8(self, engine):
        """Test read_utf8() method."""
        with patch.object(engine.Memory, 'readUtf8String', return_value="hello"):
            result = engine.read_utf8(0x1000)
            
            engine.Memory.readUtf8String.assert_called_with(0x1000)
            assert result == "hello"
    
    def test_write_utf8(self, engine):
        """Test write_utf8() method."""
        with patch.object(engine.Memory, 'writeUtf8String') as mock_write:
            engine.write_utf8(0x1000, "world")
            
            mock_write.assert_called_with(0x1000, "world")
    
    def test_alloc_utf8(self, engine):
        """Test alloc_utf8() method."""
        with patch.object(engine.Memory, 'allocUtf8String', return_value=NativePointer(0x2000)):
            result = engine.alloc_utf8("test string")
            
            engine.Memory.allocUtf8String.assert_called_with("test string")
    
    def test_alloc(self, engine):
        """Test alloc() method."""
        with patch.object(engine.Memory, 'alloc', return_value=NativePointer(0x3000)):
            result = engine.alloc(1024)
            
            engine.Memory.alloc.assert_called_with(1024)


# =============================================================================
# Hexdump Tests
# =============================================================================

class TestHexdump:
    """Tests for hexdump() method."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    @pytest.fixture
    def engine(self, mock_emulator):
        """Create a script engine."""
        return ScriptEngine(mock_emulator)
    
    def test_hexdump_with_int_address(self, engine):
        """Test hexdump() with integer address."""
        test_data = bytes(range(32))
        
        with patch.object(engine.Memory, 'readByteArray', return_value=test_data):
            result = engine.hexdump(0x1000, length=32)
            
            assert "00001000" in result  # Address should be shown
            assert "00 01 02" in result  # Hex values
    
    def test_hexdump_with_native_pointer(self, engine):
        """Test hexdump() with NativePointer."""
        test_data = bytes(range(16))
        ptr = NativePointer(0x2000)
        
        with patch.object(engine.Memory, 'readByteArray', return_value=test_data):
            result = engine.hexdump(ptr, length=16)
            
            assert "00002000" in result
    
    def test_hexdump_shows_ascii(self, engine):
        """Test hexdump() shows ASCII representation."""
        test_data = b'Hello World!....'
        
        with patch.object(engine.Memory, 'readByteArray', return_value=test_data):
            result = engine.hexdump(0x1000, length=16)
            
            assert "Hello World!" in result
    
    def test_hexdump_non_printable_as_dots(self, engine):
        """Test hexdump() shows dots for non-printable chars."""
        test_data = bytes([0x00, 0x01, 0x02, 0x7f])
        
        with patch.object(engine.Memory, 'readByteArray', return_value=test_data):
            result = engine.hexdump(0x1000, length=4)
            
            # Non-printable should be shown as dots
            assert "...." in result
    
    def test_hexdump_default_length(self, engine):
        """Test hexdump() default length is 256."""
        test_data = bytes(256)
        
        with patch.object(engine.Memory, 'readByteArray', return_value=test_data) as mock_read:
            engine.hexdump(0x1000)
            
            mock_read.assert_called_with(0x1000, 256)


# =============================================================================
# Disassemble Tests
# =============================================================================

class TestDisassemble:
    """Tests for disassemble() method."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    @pytest.fixture
    def engine(self, mock_emulator):
        """Create a script engine."""
        return ScriptEngine(mock_emulator)
    
    def test_disassemble_calls_instruction_parse(self, engine):
        """Test disassemble() calls Instruction.parseN."""
        mock_insns = [MagicMock(), MagicMock()]
        mock_insns[0].__str__ = Mock(return_value="mov r0, #0")
        mock_insns[1].__str__ = Mock(return_value="ret")
        
        with patch.object(engine.Instruction, 'parseN', return_value=mock_insns):
            result = engine.disassemble(0x1000, count=2)
            
            engine.Instruction.parseN.assert_called_with(0x1000, 2)
    
    def test_disassemble_returns_string(self, engine):
        """Test disassemble() returns formatted string."""
        mock_insns = [MagicMock(), MagicMock()]
        mock_insns[0].__str__ = Mock(return_value="push rbp")
        mock_insns[1].__str__ = Mock(return_value="mov rbp, rsp")
        
        with patch.object(engine.Instruction, 'parseN', return_value=mock_insns):
            result = engine.disassemble(0x1000)
            
            assert "push rbp" in result
            assert "mov rbp, rsp" in result
    
    def test_disassemble_default_count(self, engine):
        """Test disassemble() default count is 10."""
        with patch.object(engine.Instruction, 'parseN', return_value=[]) as mock_parse:
            engine.disassemble(0x1000)
            
            mock_parse.assert_called_with(0x1000, 10)


# =============================================================================
# Factory Function Tests
# =============================================================================

class TestCreateEngine:
    """Tests for create_engine() factory function."""
    
    def test_create_engine_returns_script_engine(self):
        """Test create_engine returns ScriptEngine instance."""
        mock_emu = MagicMock()
        
        engine = create_engine(mock_emu)
        
        assert isinstance(engine, ScriptEngine)
    
    def test_create_engine_passes_emulator(self):
        """Test create_engine passes emulator to ScriptEngine."""
        mock_emu = MagicMock()
        
        engine = create_engine(mock_emu)
        
        assert engine._emulator is mock_emu


# =============================================================================
# Integration Tests
# =============================================================================

class TestScriptEngineIntegration:
    """Integration tests for ScriptEngine."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = MagicMock()
        emu.memory = MagicMock()
        return emu
    
    def test_full_workflow(self, mock_emulator):
        """Test full script engine workflow."""
        engine = ScriptEngine(mock_emulator)
        
        # Create and run a script
        script = engine.create_script("""
x = 1 + 1
console.log("Result:", x)
""", runtime="python", name="test_workflow")
        
        script.load()
        
        # Script should be loaded and in list
        assert script._loaded
        assert script in engine._scripts
        
        # Unload all
        engine.unload_all()
        
        assert len(engine._scripts) == 0
        assert script._loaded is False
    
    def test_multiple_scripts_workflow(self, mock_emulator):
        """Test multiple scripts workflow."""
        engine = ScriptEngine(mock_emulator)
        
        # Create multiple scripts (use Python runtime explicitly)
        s1 = engine.create_script("a = 1", name="s1", runtime="python")
        s2 = engine.create_script("b = 2", name="s2", runtime="python")
        s3 = engine.create_script("c = 3", name="s3", runtime="python")
        
        # Load all
        s1.load()
        s2.load()
        s3.load()
        
        assert len(engine._scripts) == 3
        
        # All should be loaded
        for s in engine._scripts:
            assert s._loaded
        
        # Unload all
        engine.unload_all()
        
        assert len(engine._scripts) == 0
