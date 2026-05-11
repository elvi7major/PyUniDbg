"""Tests for pwntools integration."""

import pytest
import struct
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import MagicMock, patch

from pyunidbg.pwn import (
    PwnContext,
    Gadget,
    GadgetSearch,
    ROPChain,
    ShellcraftWrapper,
    FormatStringHelper,
    CyclicHelper,
    create_pwn_context,
    is_pwntools_available,
)


# ==================== Fixtures ====================

@dataclass
class MockModule:
    """Mock loaded module."""
    name: str
    base_address: int
    size: int
    path: Path = None
    
    def __post_init__(self):
        if self.path is None:
            self.path = Path(f"/lib/{self.name}.so")


class MockLoader:
    """Mock ELF loader."""
    
    def __init__(self):
        self._modules = {
            "libnative": MockModule("libnative", 0x7000000000, 0x10000),
            "libc": MockModule("libc", 0x7100000000, 0x100000),
        }
    
    def get_module(self, name: str):
        return self._modules.get(name)
    
    def list_modules(self):
        return list(self._modules.values())


class MockMemory:
    """Mock memory manager."""
    
    def __init__(self, is_64bit: bool = True):
        self._data = {}
        self._is_64bit = is_64bit
        
        # Add some mock code with ret instructions
        if is_64bit:
            # ARM64 ret = 0xD65F03C0
            code = b'\x00' * 100 + b'\xc0\x03\x5f\xd6' + b'\x00' * 100
        else:
            # ARM32 bx lr = 0xE12FFF1E
            code = b'\x00' * 100 + b'\x1e\xff\x2f\xe1' + b'\x00' * 100
        
        self._data[0x7000000000] = code
        self._data[0x7100000000] = code * 10
    
    def read(self, address: int, size: int) -> bytes:
        # Find the closest base address
        for base, data in self._data.items():
            if base <= address < base + len(data):
                offset = address - base
                return data[offset:offset + size]
        
        return b'\x00' * size


class MockEmulator:
    """Mock emulator for testing."""
    
    def __init__(self, arch: str = "arm64"):
        self.arch = arch
        self.loader = MockLoader()
        self.memory = MockMemory(is_64bit=(arch == "arm64"))
    
    def disassemble(self, address: int, size: int):
        # Return mock disassembly
        return [(address, "ret", "")]


@pytest.fixture
def mock_emulator_64():
    """Create mock ARM64 emulator."""
    return MockEmulator("arm64")


@pytest.fixture
def mock_emulator_32():
    """Create mock ARM32 emulator."""
    return MockEmulator("arm")


@pytest.fixture
def pwn_ctx_64(mock_emulator_64):
    """Create PwnContext for ARM64."""
    return PwnContext(mock_emulator_64)


@pytest.fixture
def pwn_ctx_32(mock_emulator_32):
    """Create PwnContext for ARM32."""
    return PwnContext(mock_emulator_32)


# ==================== Gadget Tests ====================

class TestGadget:
    """Test Gadget class."""
    
    def test_create_gadget(self):
        """Test creating a gadget."""
        gadget = Gadget(
            address=0x7000001000,
            insns=["pop {x0}", "ret"],
            length=8,
        )
        
        assert gadget.address == 0x7000001000
        assert len(gadget.insns) == 2
        assert gadget.length == 8
    
    def test_repr(self):
        """Test gadget string representation."""
        gadget = Gadget(
            address=0x1000,
            insns=["mov x0, x1", "ret"],
            length=8,
        )
        
        r = repr(gadget)
        
        assert "0x1000" in r
        assert "mov x0, x1" in r
        assert "ret" in r
    
    def test_str(self):
        """Test gadget string conversion."""
        gadget = Gadget(
            address=0x2000,
            insns=["pop {x0}", "ret"],
            length=8,
        )
        
        s = str(gadget)
        
        assert "0x2000" in s
        assert "pop {x0}" in s


class TestGadgetSearch:
    """Test GadgetSearch class."""
    
    def test_create_search(self):
        """Test creating a search result."""
        gadgets = [
            Gadget(0x1000, ["ret"], 4),
            Gadget(0x2000, ["ret"], 4),
        ]
        
        search = GadgetSearch(
            query="ret",
            gadgets=gadgets,
            library="libnative.so",
        )
        
        assert search.query == "ret"
        assert len(search) == 2
        assert search.library == "libnative.so"
    
    def test_iteration(self):
        """Test iterating over search results."""
        gadgets = [
            Gadget(0x1000, ["ret"], 4),
            Gadget(0x2000, ["pop {x0}", "ret"], 8),
        ]
        
        search = GadgetSearch("ret", gadgets)
        
        result = list(search)
        
        assert len(result) == 2
        assert result[0].address == 0x1000
    
    def test_repr(self):
        """Test search string representation."""
        search = GadgetSearch("pop", [Gadget(0x1000, ["pop"], 4)])
        
        r = repr(search)
        
        assert "pop" in r
        assert "1 results" in r


# ==================== ROPChain Tests ====================

class TestROPChain:
    """Test ROPChain class."""
    
    def test_create_chain(self, pwn_ctx_64):
        """Test creating a ROP chain."""
        rop = ROPChain(pwn_ctx_64, "libnative")
        
        assert len(rop) == 0
    
    def test_raw(self, pwn_ctx_64):
        """Test adding raw values."""
        rop = ROPChain(pwn_ctx_64)
        
        rop.raw(0xdeadbeef)
        rop.raw(0xcafebabe)
        
        assert len(rop) == 2
    
    def test_chain_fluent(self, pwn_ctx_64):
        """Test fluent interface."""
        rop = ROPChain(pwn_ctx_64)
        
        result = rop.raw(1).raw(2).raw(3)
        
        assert result is rop
        assert len(rop) == 3
    
    def test_chain_bytes_64(self, pwn_ctx_64):
        """Test chain generation for 64-bit."""
        rop = ROPChain(pwn_ctx_64)
        
        rop.raw(0x1234567890abcdef)
        
        chain = rop.chain()
        
        assert len(chain) == 8
        assert struct.unpack("<Q", chain)[0] == 0x1234567890abcdef
    
    def test_chain_bytes_32(self, pwn_ctx_32):
        """Test chain generation for 32-bit."""
        rop = ROPChain(pwn_ctx_32)
        
        rop.raw(0x12345678)
        
        chain = rop.chain()
        
        assert len(chain) == 4
        assert struct.unpack("<I", chain)[0] == 0x12345678
    
    def test_dump(self, pwn_ctx_64):
        """Test chain dump."""
        rop = ROPChain(pwn_ctx_64)
        
        rop.raw(0x1000)
        rop.raw(0x2000)
        
        dump = rop.dump()
        
        assert "ROP Chain" in dump
        assert "1000" in dump  # Value appears in the dump
        assert "2000" in dump
    
    def test_repr(self, pwn_ctx_64):
        """Test chain repr."""
        rop = ROPChain(pwn_ctx_64)
        rop.raw(1).raw(2)
        
        r = repr(rop)
        
        assert "ROPChain" in r
        assert "2" in r


# ==================== PwnContext Tests ====================

class TestPwnContextCreation:
    """Test PwnContext creation."""
    
    def test_create_64bit(self, mock_emulator_64):
        """Test creating 64-bit context."""
        ctx = PwnContext(mock_emulator_64)
        
        assert ctx.is_64bit
        assert ctx.emulator == mock_emulator_64
    
    def test_create_32bit(self, mock_emulator_32):
        """Test creating 32-bit context."""
        ctx = PwnContext(mock_emulator_32)
        
        assert not ctx.is_64bit
    
    def test_factory_function(self, mock_emulator_64):
        """Test create_pwn_context factory."""
        ctx = create_pwn_context(mock_emulator_64)
        
        assert isinstance(ctx, PwnContext)
    
    def test_repr(self, pwn_ctx_64):
        """Test context string representation."""
        r = repr(pwn_ctx_64)
        
        assert "PwnContext" in r
        assert "ARM64" in r
    
    def test_has_submodules(self, pwn_ctx_64):
        """Test that submodules are created."""
        assert pwn_ctx_64.shellcraft is not None
        assert pwn_ctx_64.format_string is not None
        assert pwn_ctx_64.cyclic_helper is not None


class TestPwnContextPacking:
    """Test packing/unpacking functions."""
    
    def test_p64(self, pwn_ctx_64):
        """Test 64-bit packing."""
        packed = pwn_ctx_64.p64(0x123456789abcdef0)
        
        assert len(packed) == 8
        assert packed == b'\xf0\xde\xbc\x9a\x78\x56\x34\x12'
    
    def test_p32(self, pwn_ctx_64):
        """Test 32-bit packing."""
        packed = pwn_ctx_64.p32(0x12345678)
        
        assert len(packed) == 4
        assert packed == b'\x78\x56\x34\x12'
    
    def test_p16(self, pwn_ctx_64):
        """Test 16-bit packing."""
        packed = pwn_ctx_64.p16(0x1234)
        
        assert len(packed) == 2
        assert packed == b'\x34\x12'
    
    def test_p8(self, pwn_ctx_64):
        """Test 8-bit packing."""
        packed = pwn_ctx_64.p8(0x42)
        
        assert len(packed) == 1
        assert packed == b'\x42'
    
    def test_u64(self, pwn_ctx_64):
        """Test 64-bit unpacking."""
        value = pwn_ctx_64.u64(b'\xf0\xde\xbc\x9a\x78\x56\x34\x12')
        
        assert value == 0x123456789abcdef0
    
    def test_u32(self, pwn_ctx_64):
        """Test 32-bit unpacking."""
        value = pwn_ctx_64.u32(b'\x78\x56\x34\x12')
        
        assert value == 0x12345678
    
    def test_u16(self, pwn_ctx_64):
        """Test 16-bit unpacking."""
        value = pwn_ctx_64.u16(b'\x34\x12')
        
        assert value == 0x1234
    
    def test_u8(self, pwn_ctx_64):
        """Test 8-bit unpacking."""
        value = pwn_ctx_64.u8(b'\x42')
        
        assert value == 0x42
    
    def test_u8_empty(self, pwn_ctx_64):
        """Test 8-bit unpacking with empty bytes."""
        value = pwn_ctx_64.u8(b'')
        
        assert value == 0
    
    def test_pack_64bit(self, pwn_ctx_64):
        """Test architecture-aware packing (64-bit)."""
        packed = pwn_ctx_64.pack(0x1234567890abcdef)
        
        assert len(packed) == 8
    
    def test_pack_32bit(self, pwn_ctx_32):
        """Test architecture-aware packing (32-bit)."""
        packed = pwn_ctx_32.pack(0x12345678)
        
        assert len(packed) == 4
    
    def test_unpack_64bit(self, pwn_ctx_64):
        """Test architecture-aware unpacking (64-bit)."""
        value = pwn_ctx_64.unpack(b'\x01\x02\x03\x04\x05\x06\x07\x08')
        
        assert value == 0x0807060504030201
    
    def test_unpack_32bit(self, pwn_ctx_32):
        """Test architecture-aware unpacking (32-bit)."""
        value = pwn_ctx_32.unpack(b'\x01\x02\x03\x04')
        
        assert value == 0x04030201


class TestPwnContextFlat:
    """Test flat function."""
    
    def test_flat_integers(self, pwn_ctx_64):
        """Test flattening integers."""
        result = pwn_ctx_64.flat(0x1000, 0x2000)
        
        assert len(result) == 16  # 2 x 8 bytes
    
    def test_flat_bytes(self, pwn_ctx_64):
        """Test flattening bytes."""
        result = pwn_ctx_64.flat(b'\x41\x41\x41\x41', b'\x42\x42')
        
        assert result == b'\x41\x41\x41\x41\x42\x42'
    
    def test_flat_strings(self, pwn_ctx_64):
        """Test flattening strings."""
        result = pwn_ctx_64.flat("AAAA", "BB")
        
        assert result == b'AAAABB'
    
    def test_flat_mixed(self, pwn_ctx_64):
        """Test flattening mixed types."""
        result = pwn_ctx_64.flat(0x1000, b'AAAA', "BB")
        
        assert len(result) == 8 + 4 + 2  # 8 byte int + 4 bytes + 2 bytes
    
    def test_flat_nested(self, pwn_ctx_64):
        """Test flattening nested iterables."""
        result = pwn_ctx_64.flat([0x1000, 0x2000], b'A')
        
        assert len(result) == 16 + 1


class TestPwnContextGadgetFinding:
    """Test gadget finding functionality."""
    
    def test_find_gadgets(self, pwn_ctx_64):
        """Test finding gadgets."""
        results = pwn_ctx_64.find_gadgets("libnative")
        
        assert isinstance(results, GadgetSearch)
    
    def test_find_gadgets_with_pattern(self, pwn_ctx_64):
        """Test finding gadgets with pattern."""
        results = pwn_ctx_64.find_gadgets("libnative", pattern="ret")
        
        assert results.query == "ret"
    
    def test_find_gadgets_all_libraries(self, pwn_ctx_64):
        """Test finding gadgets in all libraries."""
        results = pwn_ctx_64.find_gadgets(pattern="ret")
        
        assert results.library is None
    
    def test_find_gadgets_limit(self, pwn_ctx_64):
        """Test limiting gadget results."""
        results = pwn_ctx_64.find_gadgets("libnative", limit=5)
        
        assert len(results.gadgets) <= 5


class TestPwnContextSearch:
    """Test memory search functionality."""
    
    def test_search_bytes(self, pwn_ctx_64):
        """Test searching for bytes in memory."""
        # Search for ret instruction
        results = pwn_ctx_64.search(b'\xc0\x03\x5f\xd6', "libnative")
        
        assert isinstance(results, list)
    
    def test_search_string(self, pwn_ctx_64):
        """Test searching for string in memory."""
        results = pwn_ctx_64.search_string("test", "libnative")
        
        assert isinstance(results, list)
    
    def test_search_with_limit(self, pwn_ctx_64):
        """Test search with result limit."""
        results = pwn_ctx_64.search(b'\x00', limit=10)
        
        assert len(results) <= 10


class TestPwnContextROP:
    """Test ROP chain creation."""
    
    def test_rop_factory(self, pwn_ctx_64):
        """Test ROP chain factory."""
        rop = pwn_ctx_64.rop("libnative")
        
        assert isinstance(rop, ROPChain)
    
    def test_rop_no_library(self, pwn_ctx_64):
        """Test ROP chain without specific library."""
        rop = pwn_ctx_64.rop()
        
        assert isinstance(rop, ROPChain)


class TestPwnContextRet2Libc:
    """Test ret2libc payload generation."""
    
    def test_ret2libc_64(self, pwn_ctx_64):
        """Test ret2libc for 64-bit."""
        payload = pwn_ctx_64.ret2libc(
            system_addr=0x7100001000,
            binsh_addr=0x7100002000,
        )
        
        assert isinstance(payload, bytes)
        assert len(payload) > 0
    
    def test_ret2libc_32(self, pwn_ctx_32):
        """Test ret2libc for 32-bit."""
        payload = pwn_ctx_32.ret2libc(
            system_addr=0x41001000,
            binsh_addr=0x41002000,
        )
        
        assert isinstance(payload, bytes)
        assert len(payload) > 0
    
    def test_ret2libc_with_exit(self, pwn_ctx_64):
        """Test ret2libc with exit address."""
        payload = pwn_ctx_64.ret2libc(
            system_addr=0x7100001000,
            binsh_addr=0x7100002000,
            exit_addr=0x7100003000,
        )
        
        assert isinstance(payload, bytes)


# ==================== ShellcraftWrapper Tests ====================

class TestShellcraftWrapper:
    """Test ShellcraftWrapper class."""
    
    def test_creation(self, pwn_ctx_64):
        """Test shellcraft wrapper creation."""
        sc = pwn_ctx_64.shellcraft
        
        assert isinstance(sc, ShellcraftWrapper)
        assert sc._arch == 'aarch64'
    
    def test_creation_32bit(self, pwn_ctx_32):
        """Test shellcraft wrapper creation for 32-bit."""
        sc = pwn_ctx_32.shellcraft
        
        assert sc._arch == 'arm'


# ==================== FormatStringHelper Tests ====================

class TestFormatStringHelper:
    """Test FormatStringHelper class."""
    
    def test_creation(self, pwn_ctx_64):
        """Test format string helper creation."""
        fs = pwn_ctx_64.format_string
        
        assert isinstance(fs, FormatStringHelper)
    
    def test_leak_pattern(self):
        """Test leak pattern generation."""
        pattern = FormatStringHelper.leak_pattern(6, 5)
        
        assert b"%6$p" in pattern
        assert b"%10$p" in pattern
    
    def test_find_offset_pattern(self):
        """Test offset finding pattern."""
        pattern = FormatStringHelper.find_offset_pattern()
        
        assert pattern.startswith(b"AAAA")
        assert b"%p" in pattern


# ==================== CyclicHelper Tests ====================

class TestCyclicHelper:
    """Test CyclicHelper class."""
    
    def test_creation(self, pwn_ctx_64):
        """Test cyclic helper creation."""
        cyc = pwn_ctx_64.cyclic_helper
        
        assert isinstance(cyc, CyclicHelper)


# ==================== Utility Function Tests ====================

class TestUtilityFunctions:
    """Test utility functions."""
    
    def test_is_pwntools_available(self):
        """Test pwntools availability check."""
        result = is_pwntools_available()
        
        # Should return boolean
        assert isinstance(result, bool)


# ==================== Integration Tests ====================

class TestPwnIntegration:
    """Integration tests for pwntools module."""
    
    def test_full_workflow(self, mock_emulator_64):
        """Test complete exploit development workflow."""
        pwn = PwnContext(mock_emulator_64)
        
        # Pack/unpack
        packed = pwn.p64(0xdeadbeef)
        assert pwn.u64(packed) == 0xdeadbeef
        
        # Create ROP chain
        rop = pwn.rop("libnative")
        rop.raw(0x1000)
        rop.raw(0x2000)
        
        chain = rop.chain()
        assert len(chain) == 16
        
        # Flat
        payload = pwn.flat(
            b'A' * 64,
            0x7000001000,
            chain,
        )
        
        assert len(payload) == 64 + 8 + 16
    
    def test_32bit_workflow(self, mock_emulator_32):
        """Test 32-bit workflow."""
        pwn = PwnContext(mock_emulator_32)
        
        # Pack/unpack
        packed = pwn.p32(0xdeadbeef)
        assert pwn.u32(packed) == 0xdeadbeef
        
        # ROP
        rop = pwn.rop()
        rop.raw(0x1000)
        
        chain = rop.chain()
        assert len(chain) == 4
    
    def test_gadget_search_and_rop(self, mock_emulator_64):
        """Test combining gadget search with ROP."""
        pwn = PwnContext(mock_emulator_64)
        
        # Find gadgets
        gadgets = pwn.find_gadgets("libnative", "ret", limit=5)
        
        # Build ROP using found gadgets
        rop = pwn.rop()
        
        for gadget in gadgets.gadgets[:2]:
            rop.raw(gadget.address)
        
        chain = rop.chain()
        
        # Verify chain contains gadget addresses
        assert len(chain) == len(gadgets.gadgets[:2]) * 8
