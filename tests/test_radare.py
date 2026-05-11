"""
Tests for pyunidbg.integrations.radare module.

Tests cover:
- R2ConnectionError and R2CommandError exceptions
- R2Tool enum
- R2AnalysisLevel enum
- SymbolBind enum
- SymbolType enum
- R2Symbol dataclass (with from_dict/to_dict)
- R2BasicBlock dataclass (with from_dict/to_dict)
- R2Function dataclass (with from_dict/to_dict)
- R2XRef dataclass (with from_dict/to_dict)
- R2Section dataclass (with from_dict/to_dict)
- R2BinaryInfo dataclass (with from_dict/to_dict)
- RadareBridge class methods
- create_radare_bridge factory function
"""

import json
import pytest
from unittest.mock import Mock, MagicMock, patch, PropertyMock
from dataclasses import fields

from pyunidbg.integrations.radare import (
    R2ConnectionError,
    R2CommandError,
    R2Tool,
    R2AnalysisLevel,
    SymbolBind,
    SymbolType,
    R2Symbol,
    R2BasicBlock,
    R2Function,
    R2XRef,
    R2Section,
    R2BinaryInfo,
    RadareBridge,
    create_radare_bridge,
)


# ==================== Exception Tests ====================

class TestR2Exceptions:
    """Tests for R2 exceptions."""
    
    def test_r2_connection_error(self):
        """Test R2ConnectionError creation."""
        error = R2ConnectionError("Connection failed")
        assert str(error) == "Connection failed"
    
    def test_r2_connection_error_is_exception(self):
        """Test R2ConnectionError is an Exception."""
        error = R2ConnectionError("test")
        assert isinstance(error, Exception)
    
    def test_r2_command_error(self):
        """Test R2CommandError creation."""
        error = R2CommandError("Command failed: invalid command")
        assert "Command failed" in str(error)
    
    def test_r2_command_error_is_exception(self):
        """Test R2CommandError is an Exception."""
        error = R2CommandError("test")
        assert isinstance(error, Exception)


# ==================== R2Tool Enum Tests ====================

class TestR2Tool:
    """Tests for R2Tool enum."""
    
    def test_r2_tool_r2(self):
        """Test R2Tool.R2 value."""
        assert R2Tool.R2.value == "radare2"
    
    def test_r2_tool_rizin(self):
        """Test R2Tool.RIZIN value."""
        assert R2Tool.RIZIN.value == "rizin"
    
    def test_r2_tool_r2pipe(self):
        """Test R2Tool.R2PIPE value."""
        assert R2Tool.R2PIPE.value == "r2pipe"
    
    def test_r2_tool_http(self):
        """Test R2Tool.HTTP value."""
        assert R2Tool.HTTP.value == "http"


# ==================== R2AnalysisLevel Enum Tests ====================

class TestR2AnalysisLevel:
    """Tests for R2AnalysisLevel enum."""
    
    def test_minimal_level(self):
        """Test MINIMAL analysis level."""
        assert R2AnalysisLevel.MINIMAL.value == "a"
    
    def test_normal_level(self):
        """Test NORMAL analysis level."""
        assert R2AnalysisLevel.NORMAL.value == "aa"
    
    def test_deep_level(self):
        """Test DEEP analysis level."""
        assert R2AnalysisLevel.DEEP.value == "aaa"
    
    def test_deeper_level(self):
        """Test DEEPER analysis level."""
        assert R2AnalysisLevel.DEEPER.value == "aaaa"


# ==================== SymbolBind Enum Tests ====================

class TestSymbolBind:
    """Tests for SymbolBind enum."""
    
    def test_local_bind(self):
        """Test LOCAL binding."""
        assert SymbolBind.LOCAL.value == "LOCAL"
    
    def test_global_bind(self):
        """Test GLOBAL binding."""
        assert SymbolBind.GLOBAL.value == "GLOBAL"
    
    def test_weak_bind(self):
        """Test WEAK binding."""
        assert SymbolBind.WEAK.value == "WEAK"


# ==================== SymbolType Enum Tests ====================

class TestSymbolType:
    """Tests for SymbolType enum."""
    
    def test_func_type(self):
        """Test FUNC type."""
        assert SymbolType.FUNC.value == "FUNC"
    
    def test_object_type(self):
        """Test OBJECT type."""
        assert SymbolType.OBJECT.value == "OBJECT"
    
    def test_notype_type(self):
        """Test NOTYPE type."""
        assert SymbolType.NOTYPE.value == "NOTYPE"
    
    def test_file_type(self):
        """Test FILE type."""
        assert SymbolType.FILE.value == "FILE"
    
    def test_section_type(self):
        """Test SECTION type."""
        assert SymbolType.SECTION.value == "SECTION"


# ==================== R2Symbol Tests ====================

class TestR2Symbol:
    """Tests for R2Symbol dataclass."""
    
    def test_symbol_creation(self):
        """Test creating R2Symbol."""
        symbol = R2Symbol(
            address=0x1000,
            name="_main",
            demname="main",
            size=100
        )
        
        assert symbol.address == 0x1000
        assert symbol.name == "_main"
        assert symbol.demname == "main"
        assert symbol.size == 100
    
    def test_symbol_default_values(self):
        """Test R2Symbol default values."""
        symbol = R2Symbol(address=0x2000, name="test")
        
        assert symbol.demname == ""
        assert symbol.flagname == ""
        assert symbol.realname == ""
        assert symbol.size == 0
        assert symbol.bind == SymbolBind.GLOBAL
        assert symbol.type == SymbolType.NOTYPE
        assert symbol.is_imported == False
        assert symbol.libname == ""
        assert symbol.ordinal == 0
    
    def test_symbol_to_dict(self):
        """Test R2Symbol to_dict method."""
        symbol = R2Symbol(
            address=0x1000,
            name="_func",
            size=50,
            bind=SymbolBind.LOCAL,
            type=SymbolType.FUNC
        )
        
        d = symbol.to_dict()
        
        assert d["vaddr"] == "0x1000"
        assert d["name"] == "_func"
        assert d["size"] == 50
        assert d["bind"] == "LOCAL"
        assert d["type"] == "FUNC"
    
    def test_symbol_from_dict(self):
        """Test R2Symbol from_dict method."""
        data = {
            "vaddr": 0x3000,
            "name": "_imported",
            "demname": "imported",
            "size": 0,
            "bind": "WEAK",
            "type": "FUNC",
            "is_imported": True,
            "libname": "libc.so"
        }
        
        symbol = R2Symbol.from_dict(data)
        
        assert symbol.address == 0x3000
        assert symbol.name == "_imported"
        assert symbol.bind == SymbolBind.WEAK
        assert symbol.type == SymbolType.FUNC
        assert symbol.is_imported == True
    
    def test_symbol_from_dict_hex_address(self):
        """Test R2Symbol from_dict with hex address string."""
        data = {
            "vaddr": "0x4000",
            "name": "test"
        }
        
        symbol = R2Symbol.from_dict(data)
        assert symbol.address == 0x4000
    
    def test_symbol_from_dict_addr_key(self):
        """Test R2Symbol from_dict with 'addr' key."""
        data = {
            "addr": 0x5000,
            "name": "test"
        }
        
        symbol = R2Symbol.from_dict(data)
        assert symbol.address == 0x5000
    
    def test_symbol_from_dict_invalid_bind(self):
        """Test R2Symbol from_dict with invalid bind defaults to GLOBAL."""
        data = {
            "vaddr": 0x1000,
            "name": "test",
            "bind": "UNKNOWN"
        }
        
        symbol = R2Symbol.from_dict(data)
        assert symbol.bind == SymbolBind.GLOBAL
    
    def test_symbol_from_dict_invalid_type(self):
        """Test R2Symbol from_dict with invalid type defaults to NOTYPE."""
        data = {
            "vaddr": 0x1000,
            "name": "test",
            "type": "UNKNOWN"
        }
        
        symbol = R2Symbol.from_dict(data)
        assert symbol.type == SymbolType.NOTYPE


# ==================== R2BasicBlock Tests ====================

class TestR2BasicBlock:
    """Tests for R2BasicBlock dataclass."""
    
    def test_basic_block_creation(self):
        """Test creating R2BasicBlock."""
        bb = R2BasicBlock(
            addr=0x1000,
            size=32,
            jump=0x1020,
            fail=0x1010
        )
        
        assert bb.addr == 0x1000
        assert bb.size == 32
        assert bb.jump == 0x1020
        assert bb.fail == 0x1010
    
    def test_basic_block_defaults(self):
        """Test R2BasicBlock default values."""
        bb = R2BasicBlock(addr=0x2000, size=16)
        
        assert bb.jump is None
        assert bb.fail is None
        assert bb.opaddr == 0
        assert bb.inputs == 0
        assert bb.outputs == 0
        assert bb.ninstr == 0
        assert bb.instrs == []
    
    def test_basic_block_to_dict(self):
        """Test R2BasicBlock to_dict method."""
        bb = R2BasicBlock(
            addr=0x1000,
            size=32,
            jump=0x1020,
            fail=None,
            ninstr=5
        )
        
        d = bb.to_dict()
        
        assert d["addr"] == "0x1000"
        assert d["size"] == 32
        assert d["jump"] == "0x1020"
        assert d["fail"] is None
        assert d["ninstr"] == 5
    
    def test_basic_block_from_dict(self):
        """Test R2BasicBlock from_dict method."""
        data = {
            "addr": "0x2000",
            "size": 64,
            "jump": "0x2040",
            "fail": "0x2020",
            "inputs": 2,
            "outputs": 1
        }
        
        bb = R2BasicBlock.from_dict(data)
        
        assert bb.addr == 0x2000
        assert bb.size == 64
        assert bb.jump == 0x2040
        assert bb.fail == 0x2020
    
    def test_basic_block_from_dict_int_addresses(self):
        """Test R2BasicBlock from_dict with integer addresses."""
        data = {
            "addr": 0x3000,
            "size": 16,
            "jump": 0x3010
        }
        
        bb = R2BasicBlock.from_dict(data)
        
        assert bb.addr == 0x3000
        assert bb.jump == 0x3010


# ==================== R2Function Tests ====================

class TestR2Function:
    """Tests for R2Function dataclass."""
    
    def test_function_creation(self):
        """Test creating R2Function."""
        func = R2Function(
            address=0x1000,
            name="main",
            size=200
        )
        
        assert func.address == 0x1000
        assert func.name == "main"
        assert func.size == 200
    
    def test_function_defaults(self):
        """Test R2Function default values."""
        func = R2Function(address=0x2000, name="test")
        
        assert func.size == 0
        assert func.type == ""
        assert func.signature == ""
        assert func.noreturn == False
        assert func.stackframe == 0
        assert func.nbbs == 0
        assert func.cc == 0
        assert func.basic_blocks == []
        assert func.callrefs == []
        assert func.datarefs == []
        assert func.pseudocode == ""
    
    def test_function_to_dict(self):
        """Test R2Function to_dict method."""
        func = R2Function(
            address=0x1000,
            name="main",
            size=100,
            type="fcn",
            noreturn=False,
            nbbs=5
        )
        
        d = func.to_dict()
        
        assert d["offset"] == "0x1000"
        assert d["name"] == "main"
        assert d["size"] == 100
        assert d["nbbs"] == 5
    
    def test_function_from_dict(self):
        """Test R2Function from_dict method."""
        data = {
            "offset": "0x3000",
            "name": "func_test",
            "size": 256,
            "type": "fcn",
            "signature": "int func_test(int)",
            "noreturn": False,
            "stackframe": 32,
            "nbbs": 3,
            "cc": 2
        }
        
        func = R2Function.from_dict(data)
        
        assert func.address == 0x3000
        assert func.name == "func_test"
        assert func.size == 256
        assert func.signature == "int func_test(int)"
        assert func.nbbs == 3
    
    def test_function_from_dict_with_basic_blocks(self):
        """Test R2Function from_dict with basic blocks."""
        data = {
            "offset": 0x1000,
            "name": "main",
            "size": 100,
            "bbs": [
                {"addr": 0x1000, "size": 32, "jump": 0x1020},
                {"addr": 0x1020, "size": 16}
            ]
        }
        
        func = R2Function.from_dict(data)
        
        assert len(func.basic_blocks) == 2
        assert func.basic_blocks[0].addr == 0x1000
        assert func.basic_blocks[1].addr == 0x1020
    
    def test_function_from_dict_with_callrefs(self):
        """Test R2Function from_dict with call references."""
        data = {
            "offset": 0x1000,
            "name": "caller",
            "callrefs": [
                {"addr": 0x2000},
                {"addr": "0x3000"}
            ]
        }
        
        func = R2Function.from_dict(data)
        
        assert 0x2000 in func.callrefs
        assert 0x3000 in func.callrefs


# ==================== R2XRef Tests ====================

class TestR2XRef:
    """Tests for R2XRef dataclass."""
    
    def test_xref_creation(self):
        """Test creating R2XRef."""
        xref = R2XRef(
            from_addr=0x1000,
            to_addr=0x2000,
            type="CALL"
        )
        
        assert xref.from_addr == 0x1000
        assert xref.to_addr == 0x2000
        assert xref.type == "CALL"
    
    def test_xref_defaults(self):
        """Test R2XRef default values."""
        xref = R2XRef(from_addr=0x1000, to_addr=0x2000)
        
        assert xref.type == ""
        assert xref.opcode == ""
    
    def test_xref_to_dict(self):
        """Test R2XRef to_dict method."""
        xref = R2XRef(
            from_addr=0x1000,
            to_addr=0x2000,
            type="CODE",
            opcode="bl"
        )
        
        d = xref.to_dict()
        
        assert d["from"] == "0x1000"
        assert d["to"] == "0x2000"
        assert d["type"] == "CODE"
        assert d["opcode"] == "bl"
    
    def test_xref_from_dict(self):
        """Test R2XRef from_dict method."""
        data = {
            "from": "0x3000",
            "to": "0x4000",
            "type": "DATA"
        }
        
        xref = R2XRef.from_dict(data)
        
        assert xref.from_addr == 0x3000
        assert xref.to_addr == 0x4000
        assert xref.type == "DATA"
    
    def test_xref_from_dict_addr_key(self):
        """Test R2XRef from_dict with 'addr' key for to_addr."""
        data = {
            "from": 0x1000,
            "addr": 0x2000,
            "type": "STRING"
        }
        
        xref = R2XRef.from_dict(data)
        
        assert xref.to_addr == 0x2000


# ==================== R2Section Tests ====================

class TestR2Section:
    """Tests for R2Section dataclass."""
    
    def test_section_creation(self):
        """Test creating R2Section."""
        section = R2Section(
            name=".text",
            size=0x1000,
            vsize=0x1000,
            paddr=0x1000,
            vaddr=0x100001000
        )
        
        assert section.name == ".text"
        assert section.size == 0x1000
        assert section.vaddr == 0x100001000
    
    def test_section_defaults(self):
        """Test R2Section default values."""
        section = R2Section(
            name=".data",
            size=0x500,
            vsize=0x500,
            paddr=0x2000,
            vaddr=0x100002000
        )
        
        assert section.perm == ""
    
    def test_section_to_dict(self):
        """Test R2Section to_dict method."""
        section = R2Section(
            name=".text",
            size=0x1000,
            vsize=0x1000,
            paddr=0x1000,
            vaddr=0x100001000,
            perm="r-x"
        )
        
        d = section.to_dict()
        
        assert d["name"] == ".text"
        assert d["vaddr"] == "0x100001000"
        assert d["perm"] == "r-x"
    
    def test_section_from_dict(self):
        """Test R2Section from_dict method."""
        data = {
            "name": ".rodata",
            "size": 0x800,
            "vsize": 0x800,
            "paddr": "0x3000",
            "vaddr": "0x100003000",
            "perm": "r--"
        }
        
        section = R2Section.from_dict(data)
        
        assert section.name == ".rodata"
        assert section.paddr == 0x3000
        assert section.vaddr == 0x100003000
        assert section.perm == "r--"


# ==================== R2BinaryInfo Tests ====================

class TestR2BinaryInfo:
    """Tests for R2BinaryInfo dataclass."""
    
    def test_binary_info_creation(self):
        """Test creating R2BinaryInfo."""
        info = R2BinaryInfo(
            file="/path/to/binary",
            format="elf64",
            arch="arm",
            bits=64
        )
        
        assert info.file == "/path/to/binary"
        assert info.format == "elf64"
        assert info.arch == "arm"
        assert info.bits == 64
    
    def test_binary_info_defaults(self):
        """Test R2BinaryInfo default values."""
        info = R2BinaryInfo()
        
        assert info.file == ""
        assert info.format == ""
        assert info.arch == ""
        assert info.bits == 0
        assert info.stripped == False
        assert info.static == False
        assert info.canary == False
        assert info.nx == False
        assert info.pic == False
    
    def test_binary_info_to_dict(self):
        """Test R2BinaryInfo to_dict method."""
        info = R2BinaryInfo(
            file="/binary",
            format="macho64",
            arch="arm64",
            bits=64,
            endian="little",
            pic=True,
            nx=True
        )
        
        d = info.to_dict()
        
        assert d["file"] == "/binary"
        assert d["format"] == "macho64"
        assert d["arch"] == "arm64"
        assert d["bits"] == 64
        assert d["pic"] == True
        assert d["nx"] == True
    
    def test_binary_info_from_dict(self):
        """Test R2BinaryInfo from_dict method."""
        data = {
            "bin": {
                "file": "/test/binary",
                "format": "pe",
                "arch": "x86",
                "bits": 32,
                "machine": "i386",
                "os": "windows",
                "stripped": True,
                "canary": True
            }
        }
        
        info = R2BinaryInfo.from_dict(data)
        
        assert info.file == "/test/binary"
        assert info.format == "pe"
        assert info.bits == 32
        assert info.stripped == True
        assert info.canary == True
    
    def test_binary_info_from_dict_flat(self):
        """Test R2BinaryInfo from_dict with flat dict (no 'bin' key)."""
        data = {
            "file": "/flat/binary",
            "format": "elf32",
            "arch": "arm",
            "bits": 32
        }
        
        info = R2BinaryInfo.from_dict(data)
        
        assert info.file == "/flat/binary"
        assert info.bits == 32


# ==================== RadareBridge Tests ====================

class TestRadareBridge:
    """Tests for RadareBridge class."""
    
    def _create_mock_emulator(self) -> Mock:
        """Create a mock emulator."""
        emulator = Mock()
        emulator.add_symbol = Mock()
        return emulator
    
    def test_bridge_creation(self):
        """Test creating RadareBridge."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/path/to/binary")
        
        assert bridge._emulator == emulator
        assert bridge._binary == "/path/to/binary"
        assert not bridge.connected
    
    def test_bridge_creation_with_host(self):
        """Test creating RadareBridge with HTTP host."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, host="http://localhost:9090")
        
        assert bridge._host == "http://localhost:9090"
    
    def test_bridge_creation_with_tool(self):
        """Test creating RadareBridge with specific tool."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/test", tool=R2Tool.RIZIN)
        
        assert bridge._tool == R2Tool.RIZIN
    
    def test_bridge_connected_property(self):
        """Test connected property."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/test")
        
        assert bridge.connected == False
        bridge._connected = True
        assert bridge.connected == True
    
    def test_bridge_analyzed_property(self):
        """Test analyzed property."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/test")
        
        assert bridge.analyzed == False
        bridge._analyzed = True
        assert bridge.analyzed == True
    
    def test_bridge_symbols_property(self):
        """Test symbols property returns copy."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/test")
        
        bridge._symbols[0x1000] = R2Symbol(address=0x1000, name="test")
        
        symbols = bridge.symbols
        assert 0x1000 in symbols
        
        # Modifying returned dict doesn't affect internal
        symbols[0x2000] = R2Symbol(address=0x2000, name="new")
        assert 0x2000 not in bridge._symbols
    
    def test_bridge_functions_property(self):
        """Test functions property returns copy."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/test")
        
        bridge._functions[0x1000] = R2Function(address=0x1000, name="main")
        
        functions = bridge.functions
        assert 0x1000 in functions
    
    def test_bridge_sections_property(self):
        """Test sections property returns copy."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/test")
        
        bridge._sections.append(R2Section(
            name=".text", size=100, vsize=100, paddr=0, vaddr=0
        ))
        
        sections = bridge.sections
        assert len(sections) == 1
    
    def test_bridge_binary_info_property(self):
        """Test binary_info property."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/test")
        
        assert bridge.binary_info is None
        
        bridge._binary_info = R2BinaryInfo(file="/test")
        assert bridge.binary_info.file == "/test"
    
    def test_bridge_connect_no_binary_or_host_raises(self):
        """Test connect raises when no binary or host."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator)
        
        with pytest.raises(R2ConnectionError, match="No binary or host"):
            bridge.connect()
    
    def test_bridge_connect_already_connected(self):
        """Test connect returns True when already connected."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/test")
        bridge._connected = True
        
        assert bridge.connect() == True
    
    def test_bridge_disconnect(self):
        """Test disconnect clears connection state."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/test")
        bridge._connected = True
        
        bridge.disconnect()
        
        assert not bridge.connected
    
    def test_bridge_cmd_not_connected_raises(self):
        """Test cmd raises when not connected."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/test")
        
        with pytest.raises(R2ConnectionError, match="Not connected"):
            bridge.cmd("i")
    
    def test_bridge_cmdj_not_connected_raises(self):
        """Test cmdj raises when not connected."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/test")
        
        with pytest.raises(R2ConnectionError, match="Not connected"):
            bridge.cmdj("ij")
    
    def test_bridge_get_symbol(self):
        """Test get_symbol method."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/test")
        
        sym = R2Symbol(address=0x1000, name="_main")
        bridge._symbols[0x1000] = sym
        
        assert bridge.get_symbol(0x1000) == sym
        assert bridge.get_symbol(0x2000) is None
    
    def test_bridge_get_symbol_by_name(self):
        """Test get_symbol_by_name method."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/test")
        
        sym = R2Symbol(address=0x1000, name="_main", realname="main")
        bridge._symbols[0x1000] = sym
        
        assert bridge.get_symbol_by_name("_main") == sym
        assert bridge.get_symbol_by_name("main") == sym
        assert bridge.get_symbol_by_name("unknown") is None
    
    def test_bridge_get_function(self):
        """Test get_function method (containing address)."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/test")
        
        func = R2Function(address=0x1000, name="main", size=100)
        bridge._functions[0x1000] = func
        
        # Address within function
        assert bridge.get_function(0x1000) == func
        assert bridge.get_function(0x1050) == func
        
        # Address outside function
        assert bridge.get_function(0x2000) is None
    
    def test_bridge_get_function_at(self):
        """Test get_function_at method (exact address)."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/test")
        
        func = R2Function(address=0x1000, name="main", size=100)
        bridge._functions[0x1000] = func
        
        assert bridge.get_function_at(0x1000) == func
        assert bridge.get_function_at(0x1050) is None
    
    def test_bridge_repr(self):
        """Test __repr__ method."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/path/to/test")
        
        repr_str = repr(bridge)
        assert "/path/to/test" in repr_str
        assert "disconnected" in repr_str
        
        bridge._connected = True
        repr_str = repr(bridge)
        assert "connected" in repr_str
    
    def test_bridge_repr_with_host(self):
        """Test __repr__ with host."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, host="http://localhost:9090")
        
        repr_str = repr(bridge)
        assert "http://localhost:9090" in repr_str
    
    def test_bridge_context_manager_entry(self):
        """Test context manager __enter__."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/test")
        
        # Mock connect to avoid actual connection
        bridge.connect = Mock(return_value=True)
        
        result = bridge.__enter__()
        
        bridge.connect.assert_called_once()
        assert result is bridge
    
    def test_bridge_context_manager_exit(self):
        """Test context manager __exit__."""
        emulator = self._create_mock_emulator()
        bridge = RadareBridge(emulator, binary="/test")
        bridge._connected = True
        
        bridge.__exit__(None, None, None)
        
        assert not bridge.connected


# ==================== Bridge with Mock R2 Tests ====================

class TestRadareBridgeWithMockR2:
    """Tests for RadareBridge methods that require mocked r2 interaction."""
    
    def _create_connected_bridge(self) -> RadareBridge:
        """Create a connected bridge with mocked r2pipe."""
        emulator = Mock()
        emulator.add_symbol = Mock()
        
        bridge = RadareBridge(emulator, binary="/test")
        bridge._connected = True
        bridge._r2pipe = Mock()
        
        return bridge
    
    def test_bridge_cmd_with_r2pipe(self):
        """Test cmd method with r2pipe."""
        bridge = self._create_connected_bridge()
        bridge._r2pipe.cmd.return_value = "output"
        
        result = bridge.cmd("i")
        
        bridge._r2pipe.cmd.assert_called_with("i")
        assert result == "output"
    
    def test_bridge_cmdj_with_r2pipe(self):
        """Test cmdj method with r2pipe."""
        bridge = self._create_connected_bridge()
        bridge._r2pipe.cmdj.return_value = {"key": "value"}
        
        result = bridge.cmdj("ij")
        
        bridge._r2pipe.cmdj.assert_called_with("ij")
        assert result == {"key": "value"}
    
    def test_bridge_analyze(self):
        """Test analyze method."""
        bridge = self._create_connected_bridge()
        bridge._r2pipe.cmd.return_value = ""
        
        bridge.analyze(R2AnalysisLevel.NORMAL)
        
        bridge._r2pipe.cmd.assert_called_with("aa")
        assert bridge._analyzed == True
    
    def test_bridge_analyze_all(self):
        """Test analyze_all method."""
        bridge = self._create_connected_bridge()
        bridge._r2pipe.cmd.return_value = ""
        
        bridge.analyze_all()
        
        bridge._r2pipe.cmd.assert_called_with("aaa")
    
    def test_bridge_analyze_function(self):
        """Test analyze_function method."""
        bridge = self._create_connected_bridge()
        bridge._r2pipe.cmd.return_value = ""
        
        bridge.analyze_function(0x1000)
        
        bridge._r2pipe.cmd.assert_called_with("af @ 0x1000")
    
    def test_bridge_import_symbols(self):
        """Test import_symbols method."""
        bridge = self._create_connected_bridge()
        
        bridge._r2pipe.cmdj.side_effect = [
            [{"vaddr": 0x1000, "name": "_main", "bind": "GLOBAL", "type": "FUNC"}],
            [{"vaddr": 0x2000, "name": "printf", "is_imported": True}]
        ]
        
        symbols = bridge.import_symbols()
        
        assert 0x1000 in symbols
        assert 0x2000 in symbols
        assert symbols[0x1000].name == "_main"
        assert symbols[0x2000].is_imported == True
    
    def test_bridge_import_symbols_cached(self):
        """Test import_symbols returns cached when not refreshing."""
        bridge = self._create_connected_bridge()
        
        # Pre-populate cache
        bridge._symbols[0x1000] = R2Symbol(address=0x1000, name="cached")
        
        symbols = bridge.import_symbols(refresh=False)
        
        assert symbols[0x1000].name == "cached"
        bridge._r2pipe.cmdj.assert_not_called()
    
    def test_bridge_import_functions(self):
        """Test import_functions method."""
        bridge = self._create_connected_bridge()
        
        bridge._r2pipe.cmdj.return_value = [
            {"offset": 0x1000, "name": "main", "size": 100},
            {"offset": 0x2000, "name": "func1", "size": 50}
        ]
        
        functions = bridge.import_functions()
        
        assert 0x1000 in functions
        assert 0x2000 in functions
        assert functions[0x1000].name == "main"
    
    def test_bridge_disassemble(self):
        """Test disassemble method."""
        bridge = self._create_connected_bridge()
        
        bridge._r2pipe.cmd.return_value = "0x1000  mov x0, x1\n0x1004  ret"
        
        lines = bridge.disassemble(0x1000, count=2)
        
        bridge._r2pipe.cmd.assert_called_with("pd 2 @ 0x1000")
        assert len(lines) == 2
    
    def test_bridge_disassemble_function(self):
        """Test disassemble_function method."""
        bridge = self._create_connected_bridge()
        
        bridge._r2pipe.cmd.return_value = "; function main\nmov x0, x1\nret"
        
        output = bridge.disassemble_function(0x1000)
        
        bridge._r2pipe.cmd.assert_called_with("pdf @ 0x1000")
        assert "function" in output
    
    def test_bridge_get_esil(self):
        """Test get_esil method."""
        bridge = self._create_connected_bridge()
        
        bridge._r2pipe.cmdj.return_value = [
            {"esil": "x1,x0,="},
            {"esil": "pc,lr,="}
        ]
        
        esil = bridge.get_esil(0x1000, count=2)
        
        assert len(esil) == 2
        assert "x1,x0,=" in esil
    
    def test_bridge_get_xrefs_to(self):
        """Test get_xrefs_to method."""
        bridge = self._create_connected_bridge()
        
        bridge._r2pipe.cmdj.return_value = [
            {"from": 0x2000, "to": 0x1000, "type": "CALL"}
        ]
        
        xrefs = bridge.get_xrefs_to(0x1000)
        
        assert len(xrefs) == 1
        assert xrefs[0].from_addr == 0x2000
        assert xrefs[0].type == "CALL"
    
    def test_bridge_get_sections(self):
        """Test get_sections method."""
        bridge = self._create_connected_bridge()
        
        bridge._r2pipe.cmdj.return_value = [
            {"name": ".text", "size": 0x1000, "vsize": 0x1000, 
             "paddr": 0x1000, "vaddr": 0x100001000, "perm": "r-x"}
        ]
        
        sections = bridge.get_sections()
        
        assert len(sections) == 1
        assert sections[0].name == ".text"
    
    def test_bridge_get_strings(self):
        """Test get_strings method."""
        bridge = self._create_connected_bridge()
        
        bridge._r2pipe.cmdj.return_value = [
            {"vaddr": 0x1000, "string": "Hello, World!"},
            {"vaddr": 0x2000, "string": "ab"}  # Too short
        ]
        
        strings = bridge.get_strings(min_length=4)
        
        assert len(strings) == 1
        assert strings[0] == (0x1000, "Hello, World!")
    
    def test_bridge_read_memory(self):
        """Test read_memory method."""
        bridge = self._create_connected_bridge()
        
        bridge._r2pipe.cmd.return_value = "41424344"
        
        data = bridge.read_memory(0x1000, 4)
        
        bridge._r2pipe.cmd.assert_called_with("p8 4 @ 0x1000")
        assert data == b"ABCD"
    
    def test_bridge_write_memory(self):
        """Test write_memory method."""
        bridge = self._create_connected_bridge()
        
        bridge.write_memory(0x1000, b"\x41\x42\x43\x44")
        
        bridge._r2pipe.cmd.assert_called_with("wx 41424344 @ 0x1000")
    
    def test_bridge_set_comment(self):
        """Test set_comment method."""
        bridge = self._create_connected_bridge()
        
        bridge.set_comment(0x1000, "This is main")
        
        bridge._r2pipe.cmd.assert_called_with('CC "This is main" @ 0x1000')
    
    def test_bridge_search_bytes(self):
        """Test search_bytes method."""
        bridge = self._create_connected_bridge()
        
        bridge._r2pipe.cmdj.return_value = [
            {"offset": 0x1000},
            {"offset": 0x2000}
        ]
        
        addresses = bridge.search_bytes(b"\x41\x42")
        
        bridge._r2pipe.cmdj.assert_called_with("/xj 4142")
        assert addresses == [0x1000, 0x2000]
    
    def test_bridge_search_string(self):
        """Test search_string method."""
        bridge = self._create_connected_bridge()
        
        bridge._r2pipe.cmdj.return_value = [
            {"offset": 0x3000}
        ]
        
        addresses = bridge.search_string("hello")
        
        bridge._r2pipe.cmdj.assert_called_with("/j hello")
        assert addresses == [0x3000]
    
    def test_bridge_esil_init(self):
        """Test esil_init method."""
        bridge = self._create_connected_bridge()
        
        bridge.esil_init()
        
        calls = bridge._r2pipe.cmd.call_args_list
        assert any("aei" in str(c) for c in calls)
        assert any("aeim" in str(c) for c in calls)
    
    def test_bridge_esil_step(self):
        """Test esil_step method."""
        bridge = self._create_connected_bridge()
        
        bridge.esil_step()
        
        bridge._r2pipe.cmd.assert_called_with("aes")
    
    def test_bridge_add_flag(self):
        """Test add_flag method."""
        bridge = self._create_connected_bridge()
        
        bridge.add_flag(0x1000, "my_symbol", size=8)
        
        bridge._r2pipe.cmd.assert_called_with("f my_symbol 8 @ 0x1000")
        assert 0x1000 in bridge._symbols
    
    def test_bridge_full_sync(self):
        """Test full_sync method."""
        bridge = self._create_connected_bridge()
        
        # Mock the methods
        bridge.analyze_all = Mock()
        bridge.import_symbols = Mock(return_value={})
        bridge.import_functions = Mock(return_value={})
        bridge.get_sections = Mock(return_value=[])
        
        result = bridge.full_sync()
        
        assert result == True
        bridge.analyze_all.assert_called_once()
        bridge.import_symbols.assert_called_with(refresh=True)
        bridge.import_functions.assert_called_with(refresh=True)


# ==================== Create Factory Function Tests ====================

class TestCreateRadareBridge:
    """Tests for create_radare_bridge factory function."""
    
    def test_create_basic(self):
        """Test basic bridge creation."""
        emulator = Mock()
        
        bridge = create_radare_bridge(emulator, binary="/path/to/binary")
        
        assert bridge._emulator == emulator
        assert bridge._binary == "/path/to/binary"
        assert not bridge.connected
    
    def test_create_with_host(self):
        """Test creation with HTTP host."""
        emulator = Mock()
        
        bridge = create_radare_bridge(
            emulator,
            host="http://localhost:9090"
        )
        
        assert bridge._host == "http://localhost:9090"
    
    def test_create_with_tool(self):
        """Test creation with specific tool."""
        emulator = Mock()
        
        bridge = create_radare_bridge(
            emulator,
            binary="/test",
            tool=R2Tool.RIZIN
        )
        
        assert bridge._tool == R2Tool.RIZIN
    
    def test_create_with_auto_connect(self):
        """Test creation with auto_connect."""
        emulator = Mock()
        
        with patch.object(RadareBridge, 'connect') as mock_connect:
            mock_connect.return_value = True
            
            bridge = create_radare_bridge(
                emulator,
                binary="/test",
                auto_connect=True
            )
            
            mock_connect.assert_called_once()
    
    def test_create_with_auto_analyze(self):
        """Test creation with auto_connect and auto_analyze."""
        emulator = Mock()
        
        with patch.object(RadareBridge, 'connect') as mock_connect, \
             patch.object(RadareBridge, 'analyze_all') as mock_analyze:
            mock_connect.return_value = True
            
            bridge = create_radare_bridge(
                emulator,
                binary="/test",
                auto_connect=True,
                auto_analyze=True
            )
            
            mock_connect.assert_called_once()
            mock_analyze.assert_called_once()


# ==================== Export/Import JSON Tests ====================

class TestRadareBridgeExportImport:
    """Tests for export/import JSON functionality."""
    
    def test_export_to_json(self, tmp_path):
        """Test export_to_json method."""
        emulator = Mock()
        bridge = RadareBridge(emulator, binary="/test")
        
        # Populate with data
        bridge._binary_info = R2BinaryInfo(file="/test", arch="arm64", bits=64)
        bridge._symbols[0x1000] = R2Symbol(address=0x1000, name="_main")
        bridge._functions[0x1000] = R2Function(address=0x1000, name="main", size=100)
        bridge._sections.append(R2Section(
            name=".text", size=100, vsize=100, paddr=0, vaddr=0x1000
        ))
        
        json_path = tmp_path / "export.json"
        bridge.export_to_json(json_path)
        
        assert json_path.exists()
        
        with open(json_path) as f:
            data = json.load(f)
        
        assert data["binary_info"]["arch"] == "arm64"
        assert len(data["symbols"]) == 1
        assert len(data["functions"]) == 1
        assert len(data["sections"]) == 1
    
    def test_import_from_json(self, tmp_path):
        """Test import_from_json method."""
        emulator = Mock()
        bridge = RadareBridge(emulator, binary="/test")
        
        # Create JSON file
        data = {
            "binary_info": {"file": "/imported", "arch": "x86", "bits": 32},
            "symbols": [{"vaddr": "0x2000", "name": "_start"}],
            "functions": [{"offset": "0x2000", "name": "start", "size": 50}],
            "sections": [{"name": ".data", "size": 200, "vsize": 200, 
                         "paddr": "0x1000", "vaddr": "0x2000"}]
        }
        
        json_path = tmp_path / "import.json"
        with open(json_path, 'w') as f:
            json.dump(data, f)
        
        bridge.import_from_json(json_path)
        
        assert bridge._binary_info.arch == "x86"
        assert 0x2000 in bridge._symbols
        assert 0x2000 in bridge._functions
        assert len(bridge._sections) == 1
