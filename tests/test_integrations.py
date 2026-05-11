"""
Tests for the integrations package.

Tests cover:
- IDA Pro Bridge
- Ghidra Bridge
- Binary Ninja Bridge
- radare2/rizin Bridge
"""

import json
import pytest
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch, PropertyMock

# ==================== IDA Bridge Tests ====================

class TestIDABridge:
    """Test IDA Pro integration."""
    
    def test_ida_bridge_creation(self):
        """Test creating IDA bridge."""
        from pyunidbg.integrations.ida import IDABridge
        
        emulator = MagicMock()
        bridge = IDABridge(emulator, host="localhost", port=31337)
        
        assert bridge is not None
        assert bridge._host == "localhost"
        assert bridge._port == 31337
        assert not bridge.connected
    
    def test_ida_symbol(self):
        """Test IDASymbol dataclass."""
        from pyunidbg.integrations.ida import IDASymbol, SymbolType
        
        sym = IDASymbol(
            address=0x1000,
            name="test_func",
            size=64,
            symbol_type=SymbolType.FUNCTION,
        )
        
        assert sym.address == 0x1000
        assert sym.name == "test_func"
        assert sym.size == 64
        assert sym.symbol_type == SymbolType.FUNCTION
        
        data = sym.to_dict()
        assert data["address"] == "0x1000"
        assert data["name"] == "test_func"
        
        # From dict
        sym2 = IDASymbol.from_dict(data)
        assert sym2.address == sym.address
        assert sym2.name == sym.name
    
    def test_ida_function(self):
        """Test IDAFunction dataclass."""
        from pyunidbg.integrations.ida import IDAFunction
        
        func = IDAFunction(
            address=0x2000,
            name="main",
            size=100,
            return_type="int",
        )
        
        assert func.address == 0x2000
        assert func.name == "main"
        assert func.size == 100
        
        data = func.to_dict()
        sym2 = IDAFunction.from_dict(data)
        assert sym2.address == func.address
    
    def test_ida_comment(self):
        """Test IDAComment dataclass."""
        from pyunidbg.integrations.ida import IDAComment, CommentType
        
        comment = IDAComment(
            address=0x3000,
            text="Important function",
            comment_type=CommentType.REGULAR,
        )
        
        assert comment.address == 0x3000
        assert comment.text == "Important function"
        assert comment.comment_type == CommentType.REGULAR
    
    def test_ida_breakpoint(self):
        """Test IDABreakpoint dataclass."""
        from pyunidbg.integrations.ida import IDABreakpoint
        
        bp = IDABreakpoint(
            address=0x4000,
            enabled=True,
            condition="eax == 0",
        )
        
        assert bp.address == 0x4000
        assert bp.enabled
        assert bp.condition == "eax == 0"
    
    def test_ida_segment(self):
        """Test IDASegment dataclass."""
        from pyunidbg.integrations.ida import IDASegment
        
        seg = IDASegment(
            name=".text",
            start=0x1000,
            end=0x5000,
            permissions="r-x",
        )
        
        assert seg.name == ".text"
        assert seg.start == 0x1000
        assert seg.end == 0x5000
        assert seg.permissions == "r-x"
    
    def test_ida_symbol_type_enum(self):
        """Test SymbolType enum."""
        from pyunidbg.integrations.ida import SymbolType
        
        assert SymbolType.FUNCTION.value == "function"
        assert SymbolType.DATA.value == "data"
        assert SymbolType.IMPORT.value == "import"
    
    def test_ida_comment_type_enum(self):
        """Test CommentType enum."""
        from pyunidbg.integrations.ida import CommentType
        
        assert CommentType.REGULAR.value == "regular"
        assert CommentType.REPEATABLE.value == "repeatable"
        assert CommentType.FUNCTION.value == "function"
    
    def test_create_ida_bridge(self):
        """Test factory function."""
        from pyunidbg.integrations.ida import create_ida_bridge
        
        emulator = MagicMock()
        bridge = create_ida_bridge(emulator, host="127.0.0.1", port=9999)
        
        assert bridge._host == "127.0.0.1"
        assert bridge._port == 9999
    
    def test_ida_bridge_export_import(self):
        """Test IDA bridge JSON export/import."""
        from pyunidbg.integrations.ida import IDABridge, IDASymbol, IDAFunction
        
        emulator = MagicMock()
        bridge = IDABridge(emulator)
        
        # Add some data
        bridge._symbols[0x1000] = IDASymbol(0x1000, "sym1")
        bridge._functions[0x2000] = IDAFunction(0x2000, "func1")
        
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            bridge.export_to_json(f.name)
            
            # Clear and reimport
            bridge._symbols.clear()
            bridge._functions.clear()
            
            bridge.import_from_json(f.name)
        
        assert 0x1000 in bridge._symbols
        assert 0x2000 in bridge._functions
        Path(f.name).unlink()
    
    def test_ida_protocol(self):
        """Test IDAProtocol helper class."""
        from pyunidbg.integrations.ida import IDAProtocol
        
        # IDAProtocol is used internally
        assert hasattr(IDAProtocol, "encode_message")
        assert hasattr(IDAProtocol, "decode_header")
        assert hasattr(IDAProtocol, "decode_payload")
    
    def test_ida_event_handler(self):
        """Test IDAEventHandler."""
        from pyunidbg.integrations.ida import IDAEventHandler
        
        handler = IDAEventHandler()
        
        assert hasattr(handler, "on")
        assert hasattr(handler, "off")
        assert hasattr(handler, "emit")


# ==================== Ghidra Bridge Tests ====================

class TestGhidraBridge:
    """Test Ghidra integration."""
    
    def test_ghidra_bridge_creation(self):
        """Test creating Ghidra bridge."""
        from pyunidbg.integrations.ghidra import GhidraBridge
        
        emulator = MagicMock()
        bridge = GhidraBridge(emulator, host="localhost", port=4768)
        
        assert bridge is not None
        assert bridge._host == "localhost"
        assert bridge._port == 4768
        assert not bridge.connected
    
    def test_ghidra_symbol(self):
        """Test GhidraSymbol dataclass."""
        from pyunidbg.integrations.ghidra import GhidraSymbol
        
        sym = GhidraSymbol(
            address=0x1000,
            name="ghidra_func",
            namespace="TestNamespace",
        )
        
        assert sym.address == 0x1000
        assert sym.name == "ghidra_func"
        assert sym.namespace == "TestNamespace"
        
        data = sym.to_dict()
        assert data["address"] == "0x1000"
        
        sym2 = GhidraSymbol.from_dict(data)
        assert sym2.address == sym.address
        assert sym2.namespace == sym.namespace
    
    def test_ghidra_function(self):
        """Test GhidraFunction dataclass."""
        from pyunidbg.integrations.ghidra import GhidraFunction
        
        func = GhidraFunction(
            address=0x2000,
            name="ghidra_main",
            signature="int main(int argc, char** argv)",
        )
        
        assert func.address == 0x2000
        assert func.name == "ghidra_main"
        assert "int main" in func.signature
        
        data = func.to_dict()
        func2 = GhidraFunction.from_dict(data)
        assert func2.address == func.address
    
    def test_ghidra_data_type(self):
        """Test GhidraDataType dataclass."""
        from pyunidbg.integrations.ghidra import GhidraDataType
        
        dt = GhidraDataType(
            name="MyStruct",
            category="/user",
            size=16,
            is_structure=True,
        )
        
        assert dt.name == "MyStruct"
        assert dt.category == "/user"
        assert dt.size == 16
        assert dt.is_structure
    
    def test_ghidra_reference(self):
        """Test GhidraReference dataclass."""
        from pyunidbg.integrations.ghidra import GhidraReference, RefType
        
        ref = GhidraReference(
            from_address=0x1000,
            to_address=0x2000,
            ref_type=RefType.CALL,
        )
        
        assert ref.from_address == 0x1000
        assert ref.to_address == 0x2000
        assert ref.ref_type == RefType.CALL
    
    def test_ghidra_symbol_type_enum(self):
        """Test SymbolType enum."""
        from pyunidbg.integrations.ghidra import SymbolType
        
        assert SymbolType.FUNCTION.value == "function"
        assert SymbolType.LABEL.value == "label"
    
    def test_ghidra_ref_type_enum(self):
        """Test RefType enum."""
        from pyunidbg.integrations.ghidra import RefType
        
        assert RefType.CALL.value == "call"
        assert RefType.DATA.value == "data"
        assert RefType.READ.value == "read"
        assert RefType.WRITE.value == "write"
    
    def test_create_ghidra_bridge(self):
        """Test factory function."""
        from pyunidbg.integrations.ghidra import create_ghidra_bridge
        
        emulator = MagicMock()
        bridge = create_ghidra_bridge(emulator, host="ghidra-server", port=5555)
        
        assert bridge._host == "ghidra-server"
        assert bridge._port == 5555
    
    def test_ghidra_bridge_export_import(self):
        """Test Ghidra bridge JSON export/import."""
        from pyunidbg.integrations.ghidra import GhidraBridge, GhidraSymbol, GhidraFunction
        
        emulator = MagicMock()
        bridge = GhidraBridge(emulator)
        
        bridge._symbols[0x1000] = GhidraSymbol(0x1000, "gsym1")
        bridge._functions[0x2000] = GhidraFunction(0x2000, "gfunc1")
        
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            bridge.export_to_json(f.name)
            
            bridge._symbols.clear()
            bridge._functions.clear()
            
            bridge.import_from_json(f.name)
        
        assert 0x1000 in bridge._symbols
        assert 0x2000 in bridge._functions
        Path(f.name).unlink()
    
    def test_ghidra_function_with_decompilation(self):
        """Test GhidraFunction with decompiled code."""
        from pyunidbg.integrations.ghidra import GhidraFunction
        
        func = GhidraFunction(
            address=0x1000,
            name="test_func",
            decompiled_code="int test_func(void) {\n  return 0;\n}",
        )
        
        assert "return 0" in func.decompiled_code
    
    def test_ghidra_data_type_members(self):
        """Test GhidraDataType with members."""
        from pyunidbg.integrations.ghidra import GhidraDataType
        
        dt = GhidraDataType(
            name="Point",
            size=8,
            is_structure=True,
            members=[("x", "int", 0), ("y", "int", 4)],
        )
        
        assert len(dt.members) == 2
        assert dt.members[0] == ("x", "int", 0)


# ==================== Binary Ninja Bridge Tests ====================

class TestBinaryNinjaBridge:
    """Test Binary Ninja integration."""
    
    def test_binja_bridge_creation(self):
        """Test creating Binary Ninja bridge."""
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator, host="localhost", port=31337)
        
        assert bridge is not None
        assert bridge._host == "localhost"
        assert bridge._port == 31337
        assert not bridge.connected
    
    def test_binja_bridge_direct_api(self):
        """Test Binary Ninja bridge with direct API."""
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        
        emulator = MagicMock()
        bv = MagicMock()  # Mock BinaryView
        
        bridge = BinaryNinjaBridge(emulator, bv=bv)
        
        assert bridge._use_direct_api
        assert bridge.connected  # Direct API is always connected
    
    def test_bn_symbol(self):
        """Test BNSymbol dataclass."""
        from pyunidbg.integrations.binja import BNSymbol, SymbolType
        
        sym = BNSymbol(
            address=0x1000,
            name="bn_func",
            full_name="module::bn_func",
            symbol_type=SymbolType.FUNCTION,
        )
        
        assert sym.address == 0x1000
        assert sym.name == "bn_func"
        assert sym.symbol_type == SymbolType.FUNCTION
        
        data = sym.to_dict()
        assert data["address"] == "0x1000"
        assert data["type"] == "FunctionSymbol"
        
        sym2 = BNSymbol.from_dict(data)
        assert sym2.address == sym.address
        assert sym2.full_name == sym.full_name
    
    def test_bn_basic_block(self):
        """Test BNBasicBlock dataclass."""
        from pyunidbg.integrations.binja import BNBasicBlock
        
        bb = BNBasicBlock(
            start=0x1000,
            end=0x1020,
            index=0,
            incoming_edges=[],
            outgoing_edges=[0x1020, 0x1030],
        )
        
        assert bb.start == 0x1000
        assert bb.end == 0x1020
        assert len(bb.outgoing_edges) == 2
        
        data = bb.to_dict()
        bb2 = BNBasicBlock.from_dict(data)
        assert bb2.start == bb.start
        assert bb2.end == bb.end
    
    def test_bn_function(self):
        """Test BNFunction dataclass."""
        from pyunidbg.integrations.binja import BNFunction, BNBasicBlock
        
        func = BNFunction(
            address=0x2000,
            name="bn_main",
            return_type="int",
            calling_convention="cdecl",
            parameters=[("int", "argc"), ("char**", "argv")],
        )
        
        assert func.address == 0x2000
        assert func.name == "bn_main"
        assert func.return_type == "int"
        assert len(func.parameters) == 2
        
        data = func.to_dict()
        func2 = BNFunction.from_dict(data)
        assert func2.address == func.address
    
    def test_bn_type(self):
        """Test BNType dataclass."""
        from pyunidbg.integrations.binja import BNType
        
        t = BNType(
            name="MyStruct",
            type_class="StructureType",
            width=32,
            members=[("field1", "int", 0), ("field2", "int", 4)],
        )
        
        assert t.name == "MyStruct"
        assert t.width == 32
        assert len(t.members) == 2
        
        data = t.to_dict()
        t2 = BNType.from_dict(data)
        assert t2.name == t.name
    
    def test_binary_info(self):
        """Test BinaryInfo dataclass."""
        from pyunidbg.integrations.binja import BinaryInfo
        
        info = BinaryInfo(
            filename="test.bin",
            arch="arm",
            platform="linux-arm",
            start=0x1000,
            end=0x10000,
            entry_point=0x1000,
        )
        
        assert info.filename == "test.bin"
        assert info.arch == "arm"
        
        data = info.to_dict()
        info2 = BinaryInfo.from_dict(data)
        assert info2.filename == info.filename
    
    def test_create_binja_bridge(self):
        """Test factory function."""
        from pyunidbg.integrations.binja import create_binja_bridge
        
        emulator = MagicMock()
        bridge = create_binja_bridge(emulator, host="binja-server", port=12345)
        
        assert bridge._host == "binja-server"
        assert bridge._port == 12345
    
    def test_binja_bridge_export_import(self):
        """Test Binary Ninja bridge JSON export/import."""
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNSymbol, BNFunction
        
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator)
        
        bridge._symbols[0x1000] = BNSymbol(0x1000, "bnsym1")
        bridge._functions[0x2000] = BNFunction(0x2000, "bnfunc1")
        
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            bridge.export_to_json(f.name)
            
            bridge._symbols.clear()
            bridge._functions.clear()
            
            bridge.import_from_json(f.name)
        
        assert 0x1000 in bridge._symbols
        assert 0x2000 in bridge._functions
        Path(f.name).unlink()
    
    def test_binja_il_type_enum(self):
        """Test ILType enum."""
        from pyunidbg.integrations.binja import ILType
        
        assert ILType.LLIL.value == "llil"
        assert ILType.MLIL.value == "mlil"
        assert ILType.HLIL.value == "hlil"
    
    def test_binja_message_type_enum(self):
        """Test MessageType enum."""
        from pyunidbg.integrations.binja import MessageType
        
        assert MessageType.GET_SYMBOLS.value == "get_symbols"
        assert MessageType.GET_FUNCTIONS.value == "get_functions"


# ==================== Radare Bridge Tests ====================

class TestRadareBridge:
    """Test radare2/rizin integration."""
    
    def test_radare_bridge_creation(self):
        """Test creating radare bridge."""
        from pyunidbg.integrations.radare import RadareBridge
        
        emulator = MagicMock()
        bridge = RadareBridge(emulator, binary="/path/to/binary")
        
        assert bridge is not None
        assert bridge._binary == "/path/to/binary"
        assert not bridge.connected
    
    def test_radare_bridge_http(self):
        """Test radare bridge with HTTP."""
        from pyunidbg.integrations.radare import RadareBridge
        
        emulator = MagicMock()
        bridge = RadareBridge(emulator, host="http://localhost:9090")
        
        assert bridge._host == "http://localhost:9090"
    
    def test_r2_symbol(self):
        """Test R2Symbol dataclass."""
        from pyunidbg.integrations.radare import R2Symbol, SymbolBind, SymbolType
        
        sym = R2Symbol(
            address=0x1000,
            name="r2_func",
            size=64,
            bind=SymbolBind.GLOBAL,
            type=SymbolType.FUNC,
        )
        
        assert sym.address == 0x1000
        assert sym.name == "r2_func"
        assert sym.size == 64
        assert sym.bind == SymbolBind.GLOBAL
        assert sym.type == SymbolType.FUNC
        
        data = sym.to_dict()
        assert data["vaddr"] == "0x1000"
        
        sym2 = R2Symbol.from_dict(data)
        assert sym2.address == sym.address
    
    def test_r2_basic_block(self):
        """Test R2BasicBlock dataclass."""
        from pyunidbg.integrations.radare import R2BasicBlock
        
        bb = R2BasicBlock(
            addr=0x1000,
            size=32,
            jump=0x1020,
            fail=0x1030,
            ninstr=8,
        )
        
        assert bb.addr == 0x1000
        assert bb.size == 32
        assert bb.jump == 0x1020
        assert bb.fail == 0x1030
        
        data = bb.to_dict()
        bb2 = R2BasicBlock.from_dict(data)
        assert bb2.addr == bb.addr
    
    def test_r2_function(self):
        """Test R2Function dataclass."""
        from pyunidbg.integrations.radare import R2Function, R2BasicBlock
        
        func = R2Function(
            address=0x2000,
            name="r2_main",
            size=256,
            nbbs=5,
            cc=3,
        )
        
        assert func.address == 0x2000
        assert func.name == "r2_main"
        assert func.size == 256
        assert func.nbbs == 5
        assert func.cc == 3
        
        data = func.to_dict()
        func2 = R2Function.from_dict(data)
        assert func2.address == func.address
    
    def test_r2_xref(self):
        """Test R2XRef dataclass."""
        from pyunidbg.integrations.radare import R2XRef
        
        xref = R2XRef(
            from_addr=0x1000,
            to_addr=0x2000,
            type="CALL",
            opcode="bl 0x2000",
        )
        
        assert xref.from_addr == 0x1000
        assert xref.to_addr == 0x2000
        assert xref.type == "CALL"
        
        data = xref.to_dict()
        xref2 = R2XRef.from_dict(data)
        assert xref2.from_addr == xref.from_addr
    
    def test_r2_section(self):
        """Test R2Section dataclass."""
        from pyunidbg.integrations.radare import R2Section
        
        section = R2Section(
            name=".text",
            size=0x1000,
            vsize=0x1000,
            paddr=0x400,
            vaddr=0x10000,
            perm="r-x",
        )
        
        assert section.name == ".text"
        assert section.vaddr == 0x10000
        assert section.perm == "r-x"
        
        data = section.to_dict()
        section2 = R2Section.from_dict(data)
        assert section2.name == section.name
    
    def test_r2_binary_info(self):
        """Test R2BinaryInfo dataclass."""
        from pyunidbg.integrations.radare import R2BinaryInfo
        
        info = R2BinaryInfo(
            file="test.bin",
            format="elf",
            arch="arm",
            bits=32,
            endian="little",
            nx=True,
            pic=True,
        )
        
        assert info.file == "test.bin"
        assert info.arch == "arm"
        assert info.bits == 32
        assert info.nx
        assert info.pic
        
        data = info.to_dict()
        info2 = R2BinaryInfo.from_dict(data)
        assert info2.file == info.file
    
    def test_r2_tool_enum(self):
        """Test R2Tool enum."""
        from pyunidbg.integrations.radare import R2Tool
        
        assert R2Tool.R2.value == "radare2"
        assert R2Tool.RIZIN.value == "rizin"
    
    def test_r2_analysis_level_enum(self):
        """Test R2AnalysisLevel enum."""
        from pyunidbg.integrations.radare import R2AnalysisLevel
        
        assert R2AnalysisLevel.MINIMAL.value == "a"
        assert R2AnalysisLevel.NORMAL.value == "aa"
        assert R2AnalysisLevel.DEEP.value == "aaa"
    
    def test_create_radare_bridge(self):
        """Test factory function."""
        from pyunidbg.integrations.radare import create_radare_bridge, R2Tool
        
        emulator = MagicMock()
        bridge = create_radare_bridge(
            emulator, 
            binary="/test/binary",
            tool=R2Tool.RIZIN
        )
        
        assert bridge._binary == "/test/binary"
        assert bridge._tool == R2Tool.RIZIN
    
    def test_radare_bridge_export_import(self):
        """Test radare bridge JSON export/import."""
        from pyunidbg.integrations.radare import RadareBridge, R2Symbol, R2Function
        
        emulator = MagicMock()
        bridge = RadareBridge(emulator, binary="/test/bin")
        
        bridge._symbols[0x1000] = R2Symbol(0x1000, "r2sym1")
        bridge._functions[0x2000] = R2Function(0x2000, "r2func1")
        
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            bridge.export_to_json(f.name)
            
            bridge._symbols.clear()
            bridge._functions.clear()
            
            bridge.import_from_json(f.name)
        
        assert 0x1000 in bridge._symbols
        assert 0x2000 in bridge._functions
        Path(f.name).unlink()
    
    def test_radare_symbol_type_parsing(self):
        """Test symbol type parsing from dict."""
        from pyunidbg.integrations.radare import R2Symbol, SymbolType, SymbolBind
        
        data = {
            "vaddr": "0x1234",
            "name": "test",
            "bind": "GLOBAL",
            "type": "FUNC",
        }
        
        sym = R2Symbol.from_dict(data)
        assert sym.address == 0x1234
        assert sym.bind == SymbolBind.GLOBAL
        assert sym.type == SymbolType.FUNC
    
    def test_radare_function_with_refs(self):
        """Test function with call/data refs."""
        from pyunidbg.integrations.radare import R2Function
        
        data = {
            "offset": "0x1000",
            "name": "main",
            "size": 100,
            "callrefs": [{"addr": "0x2000"}, {"addr": "0x3000"}],
            "datarefs": [{"addr": 0x4000}],
        }
        
        func = R2Function.from_dict(data)
        assert func.address == 0x1000
        assert len(func.callrefs) == 2
        assert 0x2000 in func.callrefs
        assert 0x3000 in func.callrefs
        assert len(func.datarefs) == 1


# ==================== Package Import Tests ====================

class TestPackageImports:
    """Test package-level imports."""
    
    def test_import_ida_bridge(self):
        """Test importing IDABridge from package."""
        from pyunidbg.integrations import IDABridge
        assert IDABridge is not None
    
    def test_import_ghidra_bridge(self):
        """Test importing GhidraBridge from package."""
        from pyunidbg.integrations import GhidraBridge
        assert GhidraBridge is not None
    
    def test_import_binja_bridge(self):
        """Test importing BinaryNinjaBridge from package."""
        from pyunidbg.integrations import BinaryNinjaBridge
        assert BinaryNinjaBridge is not None
    
    def test_import_radare_bridge(self):
        """Test importing RadareBridge from package."""
        from pyunidbg.integrations import RadareBridge
        assert RadareBridge is not None
    
    def test_import_factory_functions(self):
        """Test importing factory functions."""
        from pyunidbg.integrations import (
            create_ida_bridge,
            create_ghidra_bridge,
            create_binja_bridge,
            create_radare_bridge,
        )
        assert callable(create_ida_bridge)
        assert callable(create_ghidra_bridge)
        assert callable(create_binja_bridge)
        assert callable(create_radare_bridge)
    
    def test_import_data_classes(self):
        """Test importing data classes."""
        from pyunidbg.integrations import (
            BNSymbol,
            BNFunction,
            R2Symbol,
            R2Function,
        )
        assert BNSymbol is not None
        assert BNFunction is not None
        assert R2Symbol is not None
        assert R2Function is not None


# ==================== Integration Scenario Tests ====================

class TestIntegrationScenarios:
    """Test integration usage scenarios."""
    
    def test_ida_symbol_sync_scenario(self):
        """Test syncing symbols from IDA."""
        from pyunidbg.integrations.ida import IDABridge, IDASymbol
        
        emulator = MagicMock()
        emulator.add_symbol = MagicMock()
        
        bridge = IDABridge(emulator)
        
        # Simulate imported symbols
        bridge._symbols = {
            0x1000: IDASymbol(0x1000, "func1"),
            0x2000: IDASymbol(0x2000, "func2"),
        }
        
        # Sync to emulator
        for addr, sym in bridge._symbols.items():
            emulator.add_symbol(addr, sym.name)
        
        assert emulator.add_symbol.call_count == 2
    
    def test_ghidra_decompile_scenario(self):
        """Test decompilation via Ghidra."""
        from pyunidbg.integrations.ghidra import GhidraFunction
        
        # GhidraFunction stores decompiled code
        func = GhidraFunction(
            address=0x1000,
            name="main",
            decompiled_code="""
int main(int argc, char **argv) {
    printf("Hello, World!\\n");
    return 0;
}
""",
        )
        
        result = func.decompiled_code
        assert "Hello, World" in result
    
    def test_binja_il_scenario(self):
        """Test IL access via Binary Ninja."""
        from pyunidbg.integrations.binja import BNFunction
        
        func = BNFunction(
            address=0x1000,
            name="test_func",
        )
        
        # Simulate IL
        func.llil = ["LLIL_SET_REG(x0, LLIL_CONST(0))"]
        func.mlil = ["x0 = 0"]
        func.hlil = "return 0;"
        
        assert len(func.llil) == 1
        assert "x0" in func.mlil[0]
        assert "return" in func.hlil
    
    def test_radare_esil_scenario(self):
        """Test ESIL access via radare."""
        from pyunidbg.integrations.radare import R2Function
        
        func = R2Function(
            address=0x1000,
            name="test_func",
        )
        
        # Simulate ESIL
        func.esil = [
            "1,x0,=",
            "2,x1,=",
            "x0,x1,+,x0,=",
        ]
        
        assert len(func.esil) == 3
        assert "x0" in func.esil[0]
    
    def test_multi_bridge_scenario(self):
        """Test using multiple bridges."""
        from pyunidbg.integrations.ida import IDABridge
        from pyunidbg.integrations.ghidra import GhidraBridge
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        from pyunidbg.integrations.radare import RadareBridge
        
        emulator = MagicMock()
        
        # Create all bridges
        ida = IDABridge(emulator)
        ghidra = GhidraBridge(emulator)
        binja = BinaryNinjaBridge(emulator)
        radare = RadareBridge(emulator, binary="/test/bin")
        
        assert ida is not None
        assert ghidra is not None
        assert binja is not None
        assert radare is not None
