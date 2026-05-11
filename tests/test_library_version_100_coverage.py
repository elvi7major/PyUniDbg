"""
Tests for library_version.py - 100% coverage target.

Tests cover:
- Version data structures (VersionDef, VersionNeed, VersionNeededAux, etc.)
- ELF/GNU hash functions
- Version section parsing (.gnu.version_d, .gnu.version_r, .gnu.version)
- Version matching and compatibility checking
- SONAME parsing and matching
- Versioned symbol resolution
- Library version management
"""

import struct
import pytest
from pyunidbg.core.library_version import (
    # Constants
    VER_DEF,
    VER_FLG,
    VER_NDX,
    
    # Data structures
    VersionDef,
    VersionNeed,
    VersionNeededAux,
    VersionedSymbol,
    LibraryVersion,
    
    # Hash functions
    elf_hash,
    gnu_hash,
    
    # Parser
    VersionParser,
    
    # Matcher
    VersionMatcher,
    
    # SONAME utilities
    parse_soname,
    soname_matches,
    get_library_version,
    
    # Resolver
    VersionedSymbolResolver,
    
    # Manager
    LibraryVersionManager,
)


# ==================== Constants Tests ====================

class TestConstants:
    """Test version constants."""
    
    def test_ver_def_values(self):
        """Test VER_DEF enum values."""
        assert VER_DEF.NONE == 0
        assert VER_DEF.CURRENT == 1
    
    def test_ver_flg_values(self):
        """Test VER_FLG flag values."""
        assert VER_FLG.BASE == 0x1
        assert VER_FLG.WEAK == 0x2
    
    def test_ver_flg_operations(self):
        """Test VER_FLG flag operations."""
        combined = VER_FLG.BASE | VER_FLG.WEAK
        assert combined & VER_FLG.BASE
        assert combined & VER_FLG.WEAK
        assert bool(combined)
    
    def test_ver_ndx_values(self):
        """Test VER_NDX special values."""
        assert VER_NDX.LOCAL == 0
        assert VER_NDX.GLOBAL == 1
        assert VER_NDX.LORESERVE == 0xff00
        assert VER_NDX.ELIMINATE == 0xff01


# ==================== Data Structure Tests ====================

class TestVersionDef:
    """Test VersionDef dataclass."""
    
    def test_basic_creation(self):
        """Test creating a VersionDef."""
        vd = VersionDef(
            vd_version=1,
            vd_flags=VER_FLG.BASE,
            vd_ndx=1,
            vd_cnt=1,
            vd_hash=0x12345678,
            names=["GLIBC_2.0"]
        )
        
        assert vd.vd_version == 1
        assert vd.vd_flags == VER_FLG.BASE
        assert vd.vd_ndx == 1
        assert vd.name == "GLIBC_2.0"
    
    def test_name_property(self):
        """Test name property with empty names."""
        vd = VersionDef(
            vd_version=1,
            vd_flags=VER_FLG(0),
            vd_ndx=1,
            vd_cnt=0,
            vd_hash=0
        )
        assert vd.name == ""
    
    def test_is_base_property(self):
        """Test is_base property."""
        vd_base = VersionDef(
            vd_version=1,
            vd_flags=VER_FLG.BASE,
            vd_ndx=1,
            vd_cnt=1,
            vd_hash=0,
            names=["libc.so.6"]
        )
        assert vd_base.is_base is True
        
        vd_not_base = VersionDef(
            vd_version=1,
            vd_flags=VER_FLG(0),
            vd_ndx=2,
            vd_cnt=1,
            vd_hash=0,
            names=["GLIBC_2.0"]
        )
        assert vd_not_base.is_base is False
    
    def test_predecessors_property(self):
        """Test predecessors property."""
        vd = VersionDef(
            vd_version=1,
            vd_flags=VER_FLG(0),
            vd_ndx=3,
            vd_cnt=2,
            vd_hash=0,
            names=["GLIBC_2.17", "GLIBC_2.0"]
        )
        assert vd.predecessors == ["GLIBC_2.0"]
        
        # No predecessors
        vd2 = VersionDef(
            vd_version=1,
            vd_flags=VER_FLG(0),
            vd_ndx=2,
            vd_cnt=1,
            vd_hash=0,
            names=["GLIBC_2.0"]
        )
        assert vd2.predecessors == []
    
    def test_str_representation(self):
        """Test string representation."""
        vd = VersionDef(
            vd_version=1,
            vd_flags=VER_FLG.BASE,
            vd_ndx=1,
            vd_cnt=1,
            vd_hash=0,
            names=["libc.so.6"]
        )
        s = str(vd)
        assert "VersionDef[1]" in s
        assert "libc.so.6" in s
        assert "BASE" in s
    
    def test_str_with_predecessors(self):
        """Test string representation with predecessors."""
        vd = VersionDef(
            vd_version=1,
            vd_flags=VER_FLG(0),
            vd_ndx=3,
            vd_cnt=2,
            vd_hash=0,
            names=["GLIBC_2.17", "GLIBC_2.0"]
        )
        s = str(vd)
        assert "GLIBC_2.17" in s
        assert "GLIBC_2.0" in s


class TestVersionNeed:
    """Test VersionNeed and VersionNeededAux."""
    
    def test_version_needed_aux(self):
        """Test VersionNeededAux creation."""
        aux = VersionNeededAux(
            vna_hash=0x12345678,
            vna_flags=VER_FLG(0),
            vna_other=2,
            name="GLIBC_2.17"
        )
        
        assert aux.vna_hash == 0x12345678
        assert aux.vna_other == 2
        assert aux.name == "GLIBC_2.17"
        assert aux.is_weak is False
    
    def test_version_needed_aux_weak(self):
        """Test weak version reference."""
        aux = VersionNeededAux(
            vna_hash=0,
            vna_flags=VER_FLG.WEAK,
            vna_other=3,
            name="GLIBC_PRIVATE"
        )
        assert aux.is_weak is True
    
    def test_version_needed_aux_str(self):
        """Test VersionNeededAux string representation."""
        aux = VersionNeededAux(
            vna_hash=0,
            vna_flags=VER_FLG(0),
            vna_other=2,
            name="GLIBC_2.17"
        )
        s = str(aux)
        assert "GLIBC_2.17" in s
        assert "[2]" in s
        
        # With weak flag
        aux_weak = VersionNeededAux(
            vna_hash=0,
            vna_flags=VER_FLG.WEAK,
            vna_other=3,
            name="GLIBC_PRIVATE"
        )
        s_weak = str(aux_weak)
        assert "weak" in s_weak
    
    def test_version_need(self):
        """Test VersionNeed creation."""
        aux1 = VersionNeededAux(vna_hash=0, vna_flags=VER_FLG(0), vna_other=2, name="GLIBC_2.0")
        aux2 = VersionNeededAux(vna_hash=0, vna_flags=VER_FLG(0), vna_other=3, name="GLIBC_2.17")
        
        vn = VersionNeed(
            vn_version=1,
            vn_cnt=2,
            vn_file="libc.so.6",
            entries=[aux1, aux2]
        )
        
        assert vn.vn_file == "libc.so.6"
        assert len(vn.entries) == 2
    
    def test_version_need_str(self):
        """Test VersionNeed string representation."""
        aux = VersionNeededAux(vna_hash=0, vna_flags=VER_FLG(0), vna_other=2, name="GLIBC_2.17")
        vn = VersionNeed(
            vn_version=1,
            vn_cnt=1,
            vn_file="libc.so.6",
            entries=[aux]
        )
        s = str(vn)
        assert "libc.so.6" in s
        assert "GLIBC_2.17" in s


class TestVersionedSymbol:
    """Test VersionedSymbol dataclass."""
    
    def test_basic_symbol(self):
        """Test basic versioned symbol."""
        sym = VersionedSymbol(
            name="malloc",
            version="GLIBC_2.0",
            version_index=2,
            is_hidden=False,
            is_local=False,
            address=0x12340000
        )
        
        assert sym.name == "malloc"
        assert sym.version == "GLIBC_2.0"
        assert sym.address == 0x12340000
    
    def test_full_name_default(self):
        """Test full_name with default version (@@)."""
        sym = VersionedSymbol(
            name="malloc",
            version="GLIBC_2.0",
            version_index=2,
            is_hidden=False,
            is_local=False
        )
        assert sym.full_name == "malloc@@GLIBC_2.0"
    
    def test_full_name_hidden(self):
        """Test full_name with hidden version (@)."""
        sym = VersionedSymbol(
            name="malloc",
            version="GLIBC_2.17",
            version_index=3,
            is_hidden=True,
            is_local=False
        )
        assert sym.full_name == "malloc@GLIBC_2.17"
    
    def test_full_name_no_version(self):
        """Test full_name without version."""
        sym = VersionedSymbol(
            name="malloc",
            version="",
            version_index=1,
            is_hidden=False,
            is_local=False
        )
        assert sym.full_name == "malloc"
    
    def test_str_representation(self):
        """Test string representation."""
        sym = VersionedSymbol(
            name="malloc",
            version="GLIBC_2.0",
            version_index=2,
            is_hidden=False,
            is_local=False,
            address=0x7fff0000
        )
        s = str(sym)
        assert "malloc@@GLIBC_2.0" in s
        assert "0x7fff0000" in s


class TestLibraryVersion:
    """Test LibraryVersion dataclass."""
    
    def test_basic_creation(self):
        """Test creating LibraryVersion."""
        lib = LibraryVersion(name="libc.so.6", soname="libc.so.6")
        assert lib.name == "libc.so.6"
        assert lib.soname == "libc.so.6"
    
    def test_get_version_name_local(self):
        """Test get_version_name for LOCAL."""
        lib = LibraryVersion(name="test")
        assert "*local*" in lib.get_version_name(VER_NDX.LOCAL)
    
    def test_get_version_name_global(self):
        """Test get_version_name for GLOBAL."""
        lib = LibraryVersion(name="test")
        assert "*global*" in lib.get_version_name(VER_NDX.GLOBAL)
    
    def test_get_version_name_from_definitions(self):
        """Test get_version_name from definitions."""
        lib = LibraryVersion(name="test")
        lib.definitions[2] = VersionDef(
            vd_version=1, vd_flags=VER_FLG(0), vd_ndx=2,
            vd_cnt=1, vd_hash=0, names=["GLIBC_2.0"]
        )
        assert lib.get_version_name(2) == "GLIBC_2.0"
    
    def test_get_version_name_from_cache(self):
        """Test get_version_name from cached lookup."""
        lib = LibraryVersion(name="test")
        lib.version_names[5] = "CUSTOM_1.0"
        assert lib.get_version_name(5) == "CUSTOM_1.0"
    
    def test_get_version_name_from_requirements(self):
        """Test get_version_name from requirements."""
        lib = LibraryVersion(name="test")
        aux = VersionNeededAux(vna_hash=0, vna_flags=VER_FLG(0), vna_other=7, name="EXTERN_2.0")
        lib.requirements.append(VersionNeed(
            vn_version=1, vn_cnt=1, vn_file="libext.so", entries=[aux]
        ))
        assert lib.get_version_name(7) == "EXTERN_2.0"
    
    def test_get_version_name_unknown(self):
        """Test get_version_name for unknown index."""
        lib = LibraryVersion(name="test")
        name = lib.get_version_name(99)
        assert "*unknown" in name
    
    def test_get_symbol_version(self):
        """Test get_symbol_version."""
        lib = LibraryVersion(name="test")
        lib.symbol_versions[10] = 2
        lib.version_names[2] = "GLIBC_2.0"
        
        version, hidden = lib.get_symbol_version(10)
        assert version == "GLIBC_2.0"
        assert hidden is False
    
    def test_get_symbol_version_hidden(self):
        """Test get_symbol_version with hidden flag."""
        lib = LibraryVersion(name="test")
        lib.symbol_versions[11] = 0x8003  # Hidden flag set
        lib.version_names[3] = "GLIBC_2.17"
        
        version, hidden = lib.get_symbol_version(11)
        assert version == "GLIBC_2.17"
        assert hidden is True
    
    def test_get_symbol_version_missing(self):
        """Test get_symbol_version for missing symbol."""
        lib = LibraryVersion(name="test")
        version, hidden = lib.get_symbol_version(999)
        assert version == ""
        assert hidden is False
    
    def test_get_defined_versions(self):
        """Test get_defined_versions."""
        lib = LibraryVersion(name="test")
        lib.definitions[1] = VersionDef(
            vd_version=1, vd_flags=VER_FLG.BASE, vd_ndx=1,
            vd_cnt=1, vd_hash=0, names=["libc.so.6"]
        )
        lib.definitions[2] = VersionDef(
            vd_version=1, vd_flags=VER_FLG(0), vd_ndx=2,
            vd_cnt=1, vd_hash=0, names=["GLIBC_2.0"]
        )
        lib.definitions[3] = VersionDef(
            vd_version=1, vd_flags=VER_FLG(0), vd_ndx=3,
            vd_cnt=1, vd_hash=0, names=["GLIBC_2.17"]
        )
        
        versions = lib.get_defined_versions()
        assert "GLIBC_2.0" in versions
        assert "GLIBC_2.17" in versions
        assert "libc.so.6" not in versions  # Base is excluded
    
    def test_get_required_versions(self):
        """Test get_required_versions."""
        lib = LibraryVersion(name="test")
        aux1 = VersionNeededAux(vna_hash=0, vna_flags=VER_FLG(0), vna_other=2, name="GLIBC_2.0")
        aux2 = VersionNeededAux(vna_hash=0, vna_flags=VER_FLG(0), vna_other=3, name="GLIBC_2.17")
        lib.requirements.append(VersionNeed(
            vn_version=1, vn_cnt=2, vn_file="libc.so.6", entries=[aux1, aux2]
        ))
        
        required = lib.get_required_versions()
        assert "libc.so.6" in required
        assert "GLIBC_2.0" in required["libc.so.6"]
        assert "GLIBC_2.17" in required["libc.so.6"]
    
    def test_provides_version(self):
        """Test provides_version."""
        lib = LibraryVersion(name="test")
        lib.definitions[2] = VersionDef(
            vd_version=1, vd_flags=VER_FLG(0), vd_ndx=2,
            vd_cnt=1, vd_hash=0, names=["GLIBC_2.0"]
        )
        
        assert lib.provides_version("GLIBC_2.0") is True
        assert lib.provides_version("GLIBC_2.17") is False
    
    def test_requires_version(self):
        """Test requires_version."""
        lib = LibraryVersion(name="test")
        aux = VersionNeededAux(vna_hash=0, vna_flags=VER_FLG(0), vna_other=2, name="GLIBC_2.17")
        lib.requirements.append(VersionNeed(
            vn_version=1, vn_cnt=1, vn_file="libc.so.6", entries=[aux]
        ))
        
        assert lib.requires_version("libc.so.6", "GLIBC_2.17") is True
        assert lib.requires_version("libc.so.6", "GLIBC_2.0") is False
        assert lib.requires_version("libm.so.6", "GLIBC_2.17") is False
    
    def test_str_representation(self):
        """Test string representation."""
        lib = LibraryVersion(name="test.so", soname="test.so.1")
        lib.definitions[2] = VersionDef(
            vd_version=1, vd_flags=VER_FLG(0), vd_ndx=2,
            vd_cnt=1, vd_hash=0, names=["TEST_1.0"]
        )
        aux = VersionNeededAux(vna_hash=0, vna_flags=VER_FLG(0), vna_other=3, name="GLIBC_2.0")
        lib.requirements.append(VersionNeed(
            vn_version=1, vn_cnt=1, vn_file="libc.so.6", entries=[aux]
        ))
        
        s = str(lib)
        assert "test.so" in s
        assert "SONAME: test.so.1" in s
        assert "TEST_1.0" in s
        assert "libc.so.6" in s


# ==================== Hash Function Tests ====================

class TestHashFunctions:
    """Test ELF and GNU hash functions."""
    
    def test_elf_hash_empty(self):
        """Test ELF hash of empty string."""
        h = elf_hash("")
        assert h == 0
    
    def test_elf_hash_simple(self):
        """Test ELF hash of simple strings."""
        h1 = elf_hash("malloc")
        h2 = elf_hash("free")
        
        # Different strings should have different hashes (usually)
        assert h1 != h2
        # Hashes should be consistent
        assert elf_hash("malloc") == h1
    
    def test_elf_hash_known_values(self):
        """Test ELF hash against known values."""
        # Known hash values for common symbols - verified against actual implementation
        assert elf_hash("malloc") == 0x7383353
        # Test hash is deterministic
        assert elf_hash("malloc") == elf_hash("malloc")
        assert elf_hash("free") != elf_hash("malloc")
    
    def test_gnu_hash_empty(self):
        """Test GNU hash of empty string."""
        h = gnu_hash("")
        assert h == 5381  # Initial value
    
    def test_gnu_hash_simple(self):
        """Test GNU hash of simple strings."""
        h1 = gnu_hash("malloc")
        h2 = gnu_hash("free")
        
        assert h1 != h2
        assert gnu_hash("malloc") == h1
    
    def test_gnu_hash_overflow(self):
        """Test GNU hash handles 32-bit overflow."""
        h = gnu_hash("a" * 100)
        assert h < 0x100000000


# ==================== Version Parser Tests ====================

class TestVersionParser:
    """Test VersionParser class."""
    
    def test_init_64bit(self):
        """Test 64-bit parser initialization."""
        parser = VersionParser(is_64bit=True)
        assert parser.is_64bit is True
        assert parser.ptr_size == 8
    
    def test_init_32bit(self):
        """Test 32-bit parser initialization."""
        parser = VersionParser(is_64bit=False)
        assert parser.is_64bit is False
        assert parser.ptr_size == 4
    
    def test_parse_verdef_empty(self):
        """Test parsing empty verdef section."""
        parser = VersionParser()
        result = parser.parse_verdef(b'', b'')
        assert result == {}
    
    def test_parse_verdef_basic(self):
        """Test parsing basic verdef section."""
        parser = VersionParser()
        
        # Build a minimal .gnu.version_d section
        # Verdef: version=1, flags=1 (BASE), ndx=1, cnt=1, hash=0, aux=20, next=0
        strtab = b'\x00libc.so.6\x00'  # String at offset 1
        
        verdef = bytearray()
        # Elfxx_Verdef structure (20 bytes)
        verdef.extend(struct.pack('<H', 1))  # vd_version
        verdef.extend(struct.pack('<H', VER_FLG.BASE))  # vd_flags
        verdef.extend(struct.pack('<H', 1))  # vd_ndx
        verdef.extend(struct.pack('<H', 1))  # vd_cnt
        verdef.extend(struct.pack('<I', 0))  # vd_hash
        verdef.extend(struct.pack('<I', 20))  # vd_aux (offset to verdaux)
        verdef.extend(struct.pack('<I', 0))   # vd_next (0 = end)
        
        # Elfxx_Verdaux structure (8 bytes)
        verdef.extend(struct.pack('<I', 1))  # vda_name (offset in strtab)
        verdef.extend(struct.pack('<I', 0))  # vda_next
        
        result = parser.parse_verdef(bytes(verdef), strtab)
        
        assert 1 in result
        assert result[1].name == "libc.so.6"
        assert result[1].is_base is True
    
    def test_parse_verdef_multiple(self):
        """Test parsing multiple verdef entries."""
        parser = VersionParser()
        
        # String table
        strtab = b'\x00libc.so.6\x00GLIBC_2.0\x00'
        # Offsets: 0=null, 1=libc.so.6, 11=GLIBC_2.0
        
        verdef = bytearray()
        
        # First verdef (base)
        verdef.extend(struct.pack('<H', 1))  # vd_version
        verdef.extend(struct.pack('<H', VER_FLG.BASE))  # vd_flags
        verdef.extend(struct.pack('<H', 1))  # vd_ndx
        verdef.extend(struct.pack('<H', 1))  # vd_cnt
        verdef.extend(struct.pack('<I', 0))  # vd_hash
        verdef.extend(struct.pack('<I', 20))  # vd_aux
        verdef.extend(struct.pack('<I', 28))  # vd_next (to second verdef)
        
        # First verdaux
        verdef.extend(struct.pack('<I', 1))  # vda_name
        verdef.extend(struct.pack('<I', 0))  # vda_next
        
        # Second verdef
        verdef.extend(struct.pack('<H', 1))  # vd_version
        verdef.extend(struct.pack('<H', 0))  # vd_flags (not base)
        verdef.extend(struct.pack('<H', 2))  # vd_ndx
        verdef.extend(struct.pack('<H', 1))  # vd_cnt
        verdef.extend(struct.pack('<I', 0))  # vd_hash
        verdef.extend(struct.pack('<I', 20))  # vd_aux
        verdef.extend(struct.pack('<I', 0))   # vd_next (end)
        
        # Second verdaux
        verdef.extend(struct.pack('<I', 11))  # vda_name
        verdef.extend(struct.pack('<I', 0))   # vda_next
        
        result = parser.parse_verdef(bytes(verdef), strtab)
        
        assert len(result) == 2
        assert result[1].name == "libc.so.6"
        assert result[2].name == "GLIBC_2.0"
    
    def test_parse_verdef_with_predecessors(self):
        """Test parsing verdef with predecessor versions."""
        parser = VersionParser()
        
        strtab = b'\x00GLIBC_2.17\x00GLIBC_2.0\x00'
        # 0=null, 1=GLIBC_2.17, 12=GLIBC_2.0
        
        verdef = bytearray()
        verdef.extend(struct.pack('<H', 1))  # vd_version
        verdef.extend(struct.pack('<H', 0))  # vd_flags
        verdef.extend(struct.pack('<H', 3))  # vd_ndx
        verdef.extend(struct.pack('<H', 2))  # vd_cnt (2 aux entries)
        verdef.extend(struct.pack('<I', 0))  # vd_hash
        verdef.extend(struct.pack('<I', 20))  # vd_aux
        verdef.extend(struct.pack('<I', 0))   # vd_next
        
        # First verdaux (primary name)
        verdef.extend(struct.pack('<I', 1))   # vda_name
        verdef.extend(struct.pack('<I', 8))   # vda_next (to second aux)
        
        # Second verdaux (predecessor)
        verdef.extend(struct.pack('<I', 12))  # vda_name
        verdef.extend(struct.pack('<I', 0))   # vda_next
        
        result = parser.parse_verdef(bytes(verdef), strtab)
        
        assert result[3].name == "GLIBC_2.17"
        assert result[3].predecessors == ["GLIBC_2.0"]
    
    def test_parse_verdef_unsupported_version(self):
        """Test parsing verdef with unsupported version number."""
        parser = VersionParser()
        
        strtab = b'\x00test\x00'
        verdef = bytearray()
        verdef.extend(struct.pack('<H', 99))  # Unsupported version
        verdef.extend(struct.pack('<H', 0))
        verdef.extend(struct.pack('<H', 1))
        verdef.extend(struct.pack('<H', 1))
        verdef.extend(struct.pack('<I', 0))
        verdef.extend(struct.pack('<I', 20))
        verdef.extend(struct.pack('<I', 0))
        verdef.extend(struct.pack('<I', 1))
        verdef.extend(struct.pack('<I', 0))
        
        # Should still parse but log warning
        result = parser.parse_verdef(bytes(verdef), strtab)
        assert 1 in result
    
    def test_parse_verdef_truncated(self):
        """Test parsing truncated verdef section."""
        parser = VersionParser()
        
        # Too short to contain full structure
        result = parser.parse_verdef(b'\x01\x00', b'')
        assert result == {}
    
    def test_parse_verneed_empty(self):
        """Test parsing empty verneed section."""
        parser = VersionParser()
        result = parser.parse_verneed(b'', b'')
        assert result == []
    
    def test_parse_verneed_basic(self):
        """Test parsing basic verneed section."""
        parser = VersionParser()
        
        strtab = b'\x00libc.so.6\x00GLIBC_2.17\x00'
        # 0=null, 1=libc.so.6, 11=GLIBC_2.17
        
        verneed = bytearray()
        # Elfxx_Verneed structure (16 bytes)
        verneed.extend(struct.pack('<H', 1))   # vn_version
        verneed.extend(struct.pack('<H', 1))   # vn_cnt
        verneed.extend(struct.pack('<I', 1))   # vn_file
        verneed.extend(struct.pack('<I', 16))  # vn_aux
        verneed.extend(struct.pack('<I', 0))   # vn_next
        
        # Elfxx_Vernaux structure (16 bytes)
        verneed.extend(struct.pack('<I', 0x12345678))  # vna_hash
        verneed.extend(struct.pack('<H', 0))   # vna_flags
        verneed.extend(struct.pack('<H', 2))   # vna_other
        verneed.extend(struct.pack('<I', 11))  # vna_name
        verneed.extend(struct.pack('<I', 0))   # vna_next
        
        result = parser.parse_verneed(bytes(verneed), strtab)
        
        assert len(result) == 1
        assert result[0].vn_file == "libc.so.6"
        assert len(result[0].entries) == 1
        assert result[0].entries[0].name == "GLIBC_2.17"
        assert result[0].entries[0].vna_other == 2
    
    def test_parse_verneed_multiple_entries(self):
        """Test parsing verneed with multiple aux entries."""
        parser = VersionParser()
        
        strtab = b'\x00libc.so.6\x00GLIBC_2.0\x00GLIBC_2.17\x00'
        # 0=null, 1=libc.so.6, 11=GLIBC_2.0, 21=GLIBC_2.17
        
        verneed = bytearray()
        verneed.extend(struct.pack('<H', 1))   # vn_version
        verneed.extend(struct.pack('<H', 2))   # vn_cnt (2 entries)
        verneed.extend(struct.pack('<I', 1))   # vn_file
        verneed.extend(struct.pack('<I', 16))  # vn_aux
        verneed.extend(struct.pack('<I', 0))   # vn_next
        
        # First vernaux
        verneed.extend(struct.pack('<I', 0))   # vna_hash
        verneed.extend(struct.pack('<H', 0))   # vna_flags
        verneed.extend(struct.pack('<H', 2))   # vna_other
        verneed.extend(struct.pack('<I', 11))  # vna_name
        verneed.extend(struct.pack('<I', 16))  # vna_next
        
        # Second vernaux
        verneed.extend(struct.pack('<I', 0))   # vna_hash
        verneed.extend(struct.pack('<H', 0))   # vna_flags
        verneed.extend(struct.pack('<H', 3))   # vna_other
        verneed.extend(struct.pack('<I', 21))  # vna_name
        verneed.extend(struct.pack('<I', 0))   # vna_next
        
        result = parser.parse_verneed(bytes(verneed), strtab)
        
        assert len(result) == 1
        assert len(result[0].entries) == 2
        assert result[0].entries[0].name == "GLIBC_2.0"
        assert result[0].entries[1].name == "GLIBC_2.17"
    
    def test_parse_verneed_truncated(self):
        """Test parsing truncated verneed section."""
        parser = VersionParser()
        
        result = parser.parse_verneed(b'\x01\x00', b'')
        assert result == []
    
    def test_parse_versym(self):
        """Test parsing versym section."""
        parser = VersionParser()
        
        # Symbol version indices
        versym = struct.pack('<HHHHH', 0, 1, 2, 3, 0x8002)
        
        result = parser.parse_versym(versym)
        
        assert result[0] == 0  # LOCAL
        assert result[1] == 1  # GLOBAL
        assert result[2] == 2
        assert result[3] == 3
        assert result[4] == 0x8002  # Hidden version 2
    
    def test_parse_versym_empty(self):
        """Test parsing empty versym section."""
        parser = VersionParser()
        result = parser.parse_versym(b'')
        assert result == {}
    
    def test_read_string(self):
        """Test _read_string method."""
        parser = VersionParser()
        
        strtab = b'\x00hello\x00world\x00'
        
        assert parser._read_string(strtab, 0) == ""  # Null byte
        assert parser._read_string(strtab, 1) == "hello"
        assert parser._read_string(strtab, 7) == "world"
    
    def test_read_string_no_null(self):
        """Test _read_string with no null terminator."""
        parser = VersionParser()
        
        strtab = b'no_null'
        assert parser._read_string(strtab, 0) == "no_null"
    
    def test_read_string_out_of_bounds(self):
        """Test _read_string with out of bounds offset."""
        parser = VersionParser()
        
        strtab = b'\x00test\x00'
        assert parser._read_string(strtab, 100) == ""


# ==================== Version Matcher Tests ====================

class TestVersionMatcher:
    """Test VersionMatcher class."""
    
    def test_init(self):
        """Test initialization."""
        matcher = VersionMatcher()
        assert matcher._libraries == {}
    
    def test_register_library(self):
        """Test registering a library."""
        matcher = VersionMatcher()
        lib = LibraryVersion(name="libc.so.6", soname="libc.so.6")
        
        matcher.register_library(lib)
        
        assert "libc.so.6" in matcher._libraries
    
    def test_register_library_by_name(self):
        """Test registering a library without SONAME."""
        matcher = VersionMatcher()
        lib = LibraryVersion(name="libtest.so")
        
        matcher.register_library(lib)
        
        assert "libtest.so" in matcher._libraries
    
    def test_get_library(self):
        """Test getting a registered library."""
        matcher = VersionMatcher()
        lib = LibraryVersion(name="libc.so.6", soname="libc.so.6")
        matcher.register_library(lib)
        
        result = matcher.get_library("libc.so.6")
        assert result is lib
        
        result_none = matcher.get_library("nonexistent")
        assert result_none is None
    
    def test_check_version_provides(self):
        """Test checking if library provides version."""
        matcher = VersionMatcher()
        lib = LibraryVersion(name="libc.so.6", soname="libc.so.6")
        lib.definitions[2] = VersionDef(
            vd_version=1, vd_flags=VER_FLG(0), vd_ndx=2,
            vd_cnt=1, vd_hash=0, names=["GLIBC_2.0"]
        )
        matcher.register_library(lib)
        
        assert matcher.check_version("libc.so.6", "GLIBC_2.0") is True
        assert matcher.check_version("libc.so.6", "GLIBC_2.17") is False
        assert matcher.check_version("nonexistent", "GLIBC_2.0") is False
    
    def test_check_version_cache(self):
        """Test version check caching."""
        matcher = VersionMatcher()
        lib = LibraryVersion(name="libc.so.6", soname="libc.so.6")
        lib.definitions[2] = VersionDef(
            vd_version=1, vd_flags=VER_FLG(0), vd_ndx=2,
            vd_cnt=1, vd_hash=0, names=["GLIBC_2.0"]
        )
        matcher.register_library(lib)
        
        # First check populates cache
        result1 = matcher.check_version("libc.so.6", "GLIBC_2.0")
        
        # Second check uses cache
        result2 = matcher.check_version("libc.so.6", "GLIBC_2.0")
        
        assert result1 == result2 == True
    
    def test_check_compatibility(self):
        """Test checking compatibility of library requirements."""
        matcher = VersionMatcher()
        
        # Provider library
        provider = LibraryVersion(name="libc.so.6", soname="libc.so.6")
        provider.definitions[2] = VersionDef(
            vd_version=1, vd_flags=VER_FLG(0), vd_ndx=2,
            vd_cnt=1, vd_hash=0, names=["GLIBC_2.0"]
        )
        matcher.register_library(provider)
        
        # Consumer library
        consumer = LibraryVersion(name="mylib.so")
        aux = VersionNeededAux(vna_hash=0, vna_flags=VER_FLG(0), vna_other=2, name="GLIBC_2.0")
        consumer.requirements.append(VersionNeed(
            vn_version=1, vn_cnt=1, vn_file="libc.so.6", entries=[aux]
        ))
        
        results = matcher.check_compatibility(consumer)
        
        assert len(results) == 1
        assert results[0] == ("libc.so.6", "GLIBC_2.0", True)
    
    def test_get_unsatisfied_versions(self):
        """Test getting unsatisfied version requirements."""
        matcher = VersionMatcher()
        
        # Library with unmet requirement
        lib = LibraryVersion(name="mylib.so")
        aux = VersionNeededAux(vna_hash=0, vna_flags=VER_FLG(0), vna_other=2, name="MISSING_1.0")
        lib.requirements.append(VersionNeed(
            vn_version=1, vn_cnt=1, vn_file="libmissing.so", entries=[aux]
        ))
        
        unsatisfied = matcher.get_unsatisfied_versions(lib)
        
        assert len(unsatisfied) == 1
        assert unsatisfied[0] == ("libmissing.so", "MISSING_1.0")
    
    def test_compare_versions_equal(self):
        """Test comparing equal versions."""
        matcher = VersionMatcher()
        
        assert matcher.compare_versions("GLIBC_2.17", "GLIBC_2.17") == 0
    
    def test_compare_versions_less(self):
        """Test comparing less version."""
        matcher = VersionMatcher()
        
        assert matcher.compare_versions("GLIBC_2.0", "GLIBC_2.17") == -1
        assert matcher.compare_versions("GLIBC_2.17", "GLIBC_2.17.1") == -1
    
    def test_compare_versions_greater(self):
        """Test comparing greater version."""
        matcher = VersionMatcher()
        
        assert matcher.compare_versions("GLIBC_2.17", "GLIBC_2.0") == 1
        assert matcher.compare_versions("GLIBC_2.17.1", "GLIBC_2.17") == 1
    
    def test_compare_versions_different_prefix(self):
        """Test comparing versions with different prefixes."""
        matcher = VersionMatcher()
        
        # Different prefixes - fall back to lexicographic
        result = matcher.compare_versions("GLIBC_2.0", "GCC_4.0")
        assert result in [-1, 0, 1]
    
    def test_compare_versions_no_number(self):
        """Test comparing versions without numbers."""
        matcher = VersionMatcher()
        
        result = matcher.compare_versions("GLIBC", "GLIBC")
        assert result == 0
    
    def test_get_highest_version(self):
        """Test getting highest version."""
        matcher = VersionMatcher()
        
        lib = LibraryVersion(name="libc.so.6", soname="libc.so.6")
        lib.definitions[1] = VersionDef(
            vd_version=1, vd_flags=VER_FLG.BASE, vd_ndx=1,
            vd_cnt=1, vd_hash=0, names=["libc.so.6"]
        )
        lib.definitions[2] = VersionDef(
            vd_version=1, vd_flags=VER_FLG(0), vd_ndx=2,
            vd_cnt=1, vd_hash=0, names=["GLIBC_2.0"]
        )
        lib.definitions[3] = VersionDef(
            vd_version=1, vd_flags=VER_FLG(0), vd_ndx=3,
            vd_cnt=1, vd_hash=0, names=["GLIBC_2.17"]
        )
        matcher.register_library(lib)
        
        highest = matcher.get_highest_version("libc.so.6", "GLIBC_")
        assert highest == "GLIBC_2.17"
    
    def test_get_highest_version_no_match(self):
        """Test getting highest version with no matches."""
        matcher = VersionMatcher()
        
        lib = LibraryVersion(name="libc.so.6", soname="libc.so.6")
        lib.definitions[1] = VersionDef(
            vd_version=1, vd_flags=VER_FLG.BASE, vd_ndx=1,
            vd_cnt=1, vd_hash=0, names=["libc.so.6"]
        )
        matcher.register_library(lib)
        
        highest = matcher.get_highest_version("libc.so.6", "GLIBC_")
        assert highest is None
    
    def test_get_highest_version_unknown_lib(self):
        """Test getting highest version for unknown library."""
        matcher = VersionMatcher()
        
        result = matcher.get_highest_version("nonexistent.so")
        assert result is None


# ==================== SONAME Utilities Tests ====================

class TestSONAMEUtilities:
    """Test SONAME utility functions."""
    
    def test_parse_soname_simple(self):
        """Test parsing simple SONAME."""
        base, major, full = parse_soname("libc.so.6")
        
        assert base == "libc"
        assert major == "6"
        assert full == "6"
    
    def test_parse_soname_with_minor(self):
        """Test parsing SONAME with minor version."""
        base, major, full = parse_soname("libssl.so.1.1")
        
        assert base == "libssl"
        assert major == "1"
        assert full == "1.1"
    
    def test_parse_soname_no_version(self):
        """Test parsing SONAME without version."""
        base, major, full = parse_soname("libfoo.so")
        
        assert base == "libfoo"
        assert major is None
        assert full is None
    
    def test_parse_soname_no_so(self):
        """Test parsing name without .so suffix."""
        base, major, full = parse_soname("libfoo")
        
        assert base == "libfoo"
        assert major is None
        assert full is None
    
    def test_soname_matches_exact(self):
        """Test exact SONAME match."""
        assert soname_matches("libc.so.6", "libc.so.6") is True
    
    def test_soname_matches_subversion(self):
        """Test SONAME match with subversion."""
        assert soname_matches("libc.so.6", "libc.so.6.1") is True
    
    def test_soname_matches_different_base(self):
        """Test SONAME mismatch with different base."""
        assert soname_matches("libc.so.6", "libm.so.6") is False
    
    def test_soname_matches_different_major(self):
        """Test SONAME mismatch with different major version."""
        # libssl.so.1 vs libssl.so.3 have different major versions
        assert soname_matches("libssl.so.1", "libssl.so.3") is False
    
    def test_soname_matches_same_major_different_minor(self):
        """Test SONAME match with same major but different minor (compatible)."""
        # libssl.so.1.0 and libssl.so.1.1 both have major "1" - they ARE compatible
        assert soname_matches("libssl.so.1.0", "libssl.so.1.1") is True
    
    def test_soname_matches_no_version(self):
        """Test SONAME match without version requirement."""
        assert soname_matches("libc.so", "libc.so.6") is True
    
    def test_get_library_version(self):
        """Test extracting version from library name."""
        assert get_library_version("libc.so.6") == "6"
        assert get_library_version("libssl.so.1.1") == "1.1"
        assert get_library_version("libfoo.so") is None
        assert get_library_version("libfoo") is None


# ==================== Versioned Symbol Resolver Tests ====================

class TestVersionedSymbolResolver:
    """Test VersionedSymbolResolver class."""
    
    def test_init(self):
        """Test initialization."""
        matcher = VersionMatcher()
        resolver = VersionedSymbolResolver(matcher)
        
        assert resolver._matcher is matcher
    
    def test_resolve_no_libraries(self):
        """Test resolving symbol with no registered libraries."""
        matcher = VersionMatcher()
        resolver = VersionedSymbolResolver(matcher)
        
        result = resolver.resolve("malloc")
        assert result is None
    
    def test_resolve_all_empty(self):
        """Test resolving all versions with no libraries."""
        matcher = VersionMatcher()
        resolver = VersionedSymbolResolver(matcher)
        
        results = resolver.resolve_all("malloc")
        assert results == []
    
    def test_find_symbol_versions_not_implemented(self):
        """Test _find_symbol_versions returns empty (stub)."""
        matcher = VersionMatcher()
        resolver = VersionedSymbolResolver(matcher)
        lib = LibraryVersion(name="test")
        
        result = resolver._find_symbol_versions("malloc", lib)
        assert result == []
    
    def test_get_default_version_empty(self):
        """Test _get_default_version with empty matches."""
        matcher = VersionMatcher()
        resolver = VersionedSymbolResolver(matcher)
        
        result = resolver._get_default_version([])
        assert result is None
    
    def test_get_default_version(self):
        """Test _get_default_version with matches."""
        matcher = VersionMatcher()
        resolver = VersionedSymbolResolver(matcher)
        
        matches = [(0x1000, "GLIBC_2.0"), (0x2000, "GLIBC_2.17")]
        result = resolver._get_default_version(matches)
        
        assert result == (0x1000, "GLIBC_2.0")


# ==================== Library Version Manager Tests ====================

class TestLibraryVersionManager:
    """Test LibraryVersionManager class."""
    
    def test_init(self):
        """Test initialization."""
        manager = LibraryVersionManager()
        
        assert manager._emulator is None
        assert manager._is_64bit is True
        assert manager._parser is not None
        assert manager._matcher is not None
        assert manager._resolver is not None
    
    def test_init_32bit(self):
        """Test 32-bit initialization."""
        manager = LibraryVersionManager(is_64bit=False)
        
        assert manager._is_64bit is False
        assert manager._parser.is_64bit is False
    
    def test_properties(self):
        """Test property accessors."""
        manager = LibraryVersionManager()
        
        assert manager.matcher is manager._matcher
        assert manager.resolver is manager._resolver
    
    def test_parse_library_minimal(self):
        """Test parsing library with minimal data."""
        manager = LibraryVersionManager()
        
        lib = manager.parse_library("test.so")
        
        assert lib.name == "test.so"
        assert lib.soname == ""
    
    def test_parse_library_with_soname(self):
        """Test parsing library with SONAME."""
        manager = LibraryVersionManager()
        
        lib = manager.parse_library("test.so", soname="test.so.1")
        
        assert lib.soname == "test.so.1"
    
    def test_parse_library_with_verdef(self):
        """Test parsing library with version definitions."""
        manager = LibraryVersionManager()
        
        strtab = b'\x00MYLIB_1.0\x00'
        verdef = bytearray()
        verdef.extend(struct.pack('<H', 1))  # vd_version
        verdef.extend(struct.pack('<H', 0))  # vd_flags
        verdef.extend(struct.pack('<H', 2))  # vd_ndx
        verdef.extend(struct.pack('<H', 1))  # vd_cnt
        verdef.extend(struct.pack('<I', 0))  # vd_hash
        verdef.extend(struct.pack('<I', 20))  # vd_aux
        verdef.extend(struct.pack('<I', 0))   # vd_next
        verdef.extend(struct.pack('<I', 1))   # vda_name
        verdef.extend(struct.pack('<I', 0))   # vda_next
        
        lib = manager.parse_library(
            "test.so",
            verdef_data=bytes(verdef),
            strtab_data=strtab
        )
        
        assert lib.provides_version("MYLIB_1.0")
    
    def test_parse_library_with_verneed(self):
        """Test parsing library with version requirements."""
        manager = LibraryVersionManager()
        
        strtab = b'\x00libc.so.6\x00GLIBC_2.0\x00'
        verneed = bytearray()
        verneed.extend(struct.pack('<H', 1))   # vn_version
        verneed.extend(struct.pack('<H', 1))   # vn_cnt
        verneed.extend(struct.pack('<I', 1))   # vn_file
        verneed.extend(struct.pack('<I', 16))  # vn_aux
        verneed.extend(struct.pack('<I', 0))   # vn_next
        verneed.extend(struct.pack('<I', 0))   # vna_hash
        verneed.extend(struct.pack('<H', 0))   # vna_flags
        verneed.extend(struct.pack('<H', 2))   # vna_other
        verneed.extend(struct.pack('<I', 11))  # vna_name
        verneed.extend(struct.pack('<I', 0))   # vna_next
        
        lib = manager.parse_library(
            "test.so",
            verneed_data=bytes(verneed),
            strtab_data=strtab
        )
        
        assert lib.requires_version("libc.so.6", "GLIBC_2.0")
    
    def test_parse_library_with_versym(self):
        """Test parsing library with symbol versions."""
        manager = LibraryVersionManager()
        
        versym = struct.pack('<HHH', 0, 1, 2)
        
        lib = manager.parse_library("test.so", versym_data=versym)
        
        assert lib.symbol_versions[0] == 0
        assert lib.symbol_versions[1] == 1
        assert lib.symbol_versions[2] == 2
    
    def test_get_library(self):
        """Test getting registered library."""
        manager = LibraryVersionManager()
        
        lib = manager.parse_library("test.so")
        
        result = manager.get_library("test.so")
        assert result is lib
        
        result_none = manager.get_library("nonexistent")
        assert result_none is None
    
    def test_check_all_requirements_satisfied(self):
        """Test checking all requirements when satisfied."""
        manager = LibraryVersionManager()
        
        # Provider
        strtab1 = b'\x00GLIBC_2.0\x00'
        verdef = bytearray()
        verdef.extend(struct.pack('<H', 1))
        verdef.extend(struct.pack('<H', 0))
        verdef.extend(struct.pack('<H', 2))
        verdef.extend(struct.pack('<H', 1))
        verdef.extend(struct.pack('<I', 0))
        verdef.extend(struct.pack('<I', 20))
        verdef.extend(struct.pack('<I', 0))
        verdef.extend(struct.pack('<I', 1))
        verdef.extend(struct.pack('<I', 0))
        manager.parse_library("libc.so.6", verdef_data=bytes(verdef), strtab_data=strtab1, soname="libc.so.6")
        
        # Consumer
        strtab2 = b'\x00libc.so.6\x00GLIBC_2.0\x00'
        verneed = bytearray()
        verneed.extend(struct.pack('<H', 1))
        verneed.extend(struct.pack('<H', 1))
        verneed.extend(struct.pack('<I', 1))
        verneed.extend(struct.pack('<I', 16))
        verneed.extend(struct.pack('<I', 0))
        verneed.extend(struct.pack('<I', 0))
        verneed.extend(struct.pack('<H', 0))
        verneed.extend(struct.pack('<H', 2))
        verneed.extend(struct.pack('<I', 11))
        verneed.extend(struct.pack('<I', 0))
        manager.parse_library("mylib.so", verneed_data=bytes(verneed), strtab_data=strtab2)
        
        unsatisfied = manager.check_all_requirements()
        
        assert unsatisfied == {}
    
    def test_check_all_requirements_unsatisfied(self):
        """Test checking all requirements when unsatisfied."""
        manager = LibraryVersionManager()
        
        # Consumer with unmet requirement
        strtab = b'\x00missing.so\x00MISSING_1.0\x00'
        verneed = bytearray()
        verneed.extend(struct.pack('<H', 1))
        verneed.extend(struct.pack('<H', 1))
        verneed.extend(struct.pack('<I', 1))
        verneed.extend(struct.pack('<I', 16))
        verneed.extend(struct.pack('<I', 0))
        verneed.extend(struct.pack('<I', 0))
        verneed.extend(struct.pack('<H', 0))
        verneed.extend(struct.pack('<H', 2))
        verneed.extend(struct.pack('<I', 12))
        verneed.extend(struct.pack('<I', 0))
        manager.parse_library("mylib.so", verneed_data=bytes(verneed), strtab_data=strtab)
        
        unsatisfied = manager.check_all_requirements()
        
        assert "mylib.so" in unsatisfied
        assert ("missing.so", "MISSING_1.0") in unsatisfied["mylib.so"]
    
    def test_get_version_report(self):
        """Test generating version report."""
        manager = LibraryVersionManager()
        
        manager.parse_library("test.so", soname="test.so.1")
        
        report = manager.get_version_report()
        
        assert "Library Version Report" in report
        assert "test.so" in report


# ==================== Integration Tests ====================

class TestIntegration:
    """Integration tests combining multiple components."""
    
    def test_full_workflow(self):
        """Test complete version management workflow."""
        manager = LibraryVersionManager()
        
        # Build libc mock
        libc_strtab = b'\x00libc.so.6\x00GLIBC_2.0\x00GLIBC_2.17\x00'
        libc_verdef = bytearray()
        
        # Base version
        libc_verdef.extend(struct.pack('<H', 1))
        libc_verdef.extend(struct.pack('<H', VER_FLG.BASE))
        libc_verdef.extend(struct.pack('<H', 1))
        libc_verdef.extend(struct.pack('<H', 1))
        libc_verdef.extend(struct.pack('<I', 0))
        libc_verdef.extend(struct.pack('<I', 20))
        libc_verdef.extend(struct.pack('<I', 28))
        libc_verdef.extend(struct.pack('<I', 1))
        libc_verdef.extend(struct.pack('<I', 0))
        
        # GLIBC_2.0
        libc_verdef.extend(struct.pack('<H', 1))
        libc_verdef.extend(struct.pack('<H', 0))
        libc_verdef.extend(struct.pack('<H', 2))
        libc_verdef.extend(struct.pack('<H', 1))
        libc_verdef.extend(struct.pack('<I', 0))
        libc_verdef.extend(struct.pack('<I', 20))
        libc_verdef.extend(struct.pack('<I', 28))
        libc_verdef.extend(struct.pack('<I', 11))
        libc_verdef.extend(struct.pack('<I', 0))
        
        # GLIBC_2.17
        libc_verdef.extend(struct.pack('<H', 1))
        libc_verdef.extend(struct.pack('<H', 0))
        libc_verdef.extend(struct.pack('<H', 3))
        libc_verdef.extend(struct.pack('<H', 1))
        libc_verdef.extend(struct.pack('<I', 0))
        libc_verdef.extend(struct.pack('<I', 20))
        libc_verdef.extend(struct.pack('<I', 0))
        libc_verdef.extend(struct.pack('<I', 21))
        libc_verdef.extend(struct.pack('<I', 0))
        
        libc = manager.parse_library(
            "libc.so.6",
            verdef_data=bytes(libc_verdef),
            strtab_data=libc_strtab,
            soname="libc.so.6"
        )
        
        # Verify
        assert libc.provides_version("GLIBC_2.0")
        assert libc.provides_version("GLIBC_2.17")
        
        # Get highest version
        highest = manager.matcher.get_highest_version("libc.so.6", "GLIBC_")
        assert highest == "GLIBC_2.17"
    
    def test_version_compatibility_check(self):
        """Test version compatibility checking."""
        manager = LibraryVersionManager()
        
        # Create provider with GLIBC_2.0 only
        provider_strtab = b'\x00GLIBC_2.0\x00'
        provider_verdef = bytearray()
        provider_verdef.extend(struct.pack('<H', 1))
        provider_verdef.extend(struct.pack('<H', 0))
        provider_verdef.extend(struct.pack('<H', 2))
        provider_verdef.extend(struct.pack('<H', 1))
        provider_verdef.extend(struct.pack('<I', 0))
        provider_verdef.extend(struct.pack('<I', 20))
        provider_verdef.extend(struct.pack('<I', 0))
        provider_verdef.extend(struct.pack('<I', 1))
        provider_verdef.extend(struct.pack('<I', 0))
        
        manager.parse_library(
            "libc.so.6",
            verdef_data=bytes(provider_verdef),
            strtab_data=provider_strtab,
            soname="libc.so.6"
        )
        
        # Create consumer requiring GLIBC_2.17 (not provided)
        consumer_strtab = b'\x00libc.so.6\x00GLIBC_2.17\x00'
        consumer_verneed = bytearray()
        consumer_verneed.extend(struct.pack('<H', 1))
        consumer_verneed.extend(struct.pack('<H', 1))
        consumer_verneed.extend(struct.pack('<I', 1))
        consumer_verneed.extend(struct.pack('<I', 16))
        consumer_verneed.extend(struct.pack('<I', 0))
        consumer_verneed.extend(struct.pack('<I', 0))
        consumer_verneed.extend(struct.pack('<H', 0))
        consumer_verneed.extend(struct.pack('<H', 3))
        consumer_verneed.extend(struct.pack('<I', 11))
        consumer_verneed.extend(struct.pack('<I', 0))
        
        consumer = manager.parse_library(
            "mylib.so",
            verneed_data=bytes(consumer_verneed),
            strtab_data=consumer_strtab
        )
        
        # Check requirements
        unsatisfied = manager.matcher.get_unsatisfied_versions(consumer)
        
        assert len(unsatisfied) == 1
        assert unsatisfied[0] == ("libc.so.6", "GLIBC_2.17")


# ==================== Edge Cases ====================

class TestEdgeCases:
    """Test edge cases and error handling."""
    
    def test_parse_verdef_truncated_aux(self):
        """Test parsing verdef with truncated aux data."""
        parser = VersionParser()
        
        strtab = b'\x00test\x00'
        verdef = bytearray()
        verdef.extend(struct.pack('<H', 1))
        verdef.extend(struct.pack('<H', 0))
        verdef.extend(struct.pack('<H', 1))
        verdef.extend(struct.pack('<H', 1))
        verdef.extend(struct.pack('<I', 0))
        verdef.extend(struct.pack('<I', 20))  # aux offset
        verdef.extend(struct.pack('<I', 0))
        # Missing aux data!
        
        result = parser.parse_verdef(bytes(verdef), strtab)
        # Should handle gracefully
        assert 1 in result
        assert result[1].names == []  # No names due to truncated aux
    
    def test_parse_verneed_truncated_aux(self):
        """Test parsing verneed with truncated aux data."""
        parser = VersionParser()
        
        strtab = b'\x00file.so\x00'
        verneed = bytearray()
        verneed.extend(struct.pack('<H', 1))
        verneed.extend(struct.pack('<H', 1))
        verneed.extend(struct.pack('<I', 1))
        verneed.extend(struct.pack('<I', 16))  # aux offset
        verneed.extend(struct.pack('<I', 0))
        # Missing aux data!
        
        result = parser.parse_verneed(bytes(verneed), strtab)
        
        assert len(result) == 1
        assert result[0].entries == []  # No entries due to truncated aux
    
    def test_hash_unicode(self):
        """Test hash functions with unicode strings."""
        h1 = elf_hash("test_日本語")
        h2 = gnu_hash("test_日本語")
        
        assert h1 != 0
        assert h2 != 0
    
    def test_version_matcher_cache_clear(self):
        """Test that registering library clears cache."""
        matcher = VersionMatcher()
        
        lib1 = LibraryVersion(name="lib1")
        lib1.definitions[2] = VersionDef(
            vd_version=1, vd_flags=VER_FLG(0), vd_ndx=2,
            vd_cnt=1, vd_hash=0, names=["V1.0"]
        )
        matcher.register_library(lib1)
        
        # Populate cache
        matcher.check_version("lib1", "V1.0")
        assert len(matcher._compat_cache) > 0
        
        # Register new library should clear cache
        lib2 = LibraryVersion(name="lib2")
        matcher.register_library(lib2)
        
        assert len(matcher._compat_cache) == 0
    
    def test_compare_versions_complex(self):
        """Test comparing complex version strings."""
        matcher = VersionMatcher()
        
        # Multi-part versions
        assert matcher.compare_versions("GLIBC_2.0.0", "GLIBC_2.0") == 0
        assert matcher.compare_versions("GLIBC_2.0.1", "GLIBC_2.0") == 1
        
        # Shorter version first with trailing zeros in longer version (line 602)
        assert matcher.compare_versions("GLIBC_2.0", "GLIBC_2.0.0") == 0
        
        # With underscores
        assert matcher.compare_versions("GCC_3.0", "GCC_4.0") == -1
    
    def test_soname_matches_edge_cases(self):
        """Test SONAME matching edge cases."""
        # Both without version
        assert soname_matches("libfoo.so", "libfoo.so") is True
        
        # Empty base
        assert soname_matches(".so.1", ".so.1") is True
    
    def test_version_key_no_prefix(self):
        """Test _version_key with no prefix."""
        matcher = VersionMatcher()
        
        key1 = matcher._version_key("GLIBC_2.17", "")
        key2 = matcher._version_key("GLIBC_2.0", "")
        
        assert key1 > key2
    
    def test_library_version_empty_requirements(self):
        """Test LibraryVersion with empty requirements."""
        lib = LibraryVersion(name="test")
        
        required = lib.get_required_versions()
        assert required == {}
    
    def test_resolver_with_specific_version(self):
        """Test resolver with specific version requirement."""
        matcher = VersionMatcher()
        lib = LibraryVersion(name="lib")
        matcher.register_library(lib)
        
        resolver = VersionedSymbolResolver(matcher)
        
        # Should not find anything (stub implementation)
        result = resolver.resolve("symbol", required_version="V1.0")
        assert result is None
    
    def test_resolver_search_libs(self):
        """Test resolver with specific search libs."""
        matcher = VersionMatcher()
        lib1 = LibraryVersion(name="lib1")
        lib2 = LibraryVersion(name="lib2")
        matcher.register_library(lib1)
        matcher.register_library(lib2)
        
        
        resolver = VersionedSymbolResolver(matcher)
        
        # Search only lib1
        result = resolver.resolve_all("symbol", search_libs=["lib1"])
        assert result == []


class TestCoverageGaps:
    """Tests specifically targeting uncovered lines."""
    
    def test_parse_verneed_multiple_entries_vn_next(self):
        """Test parse_verneed with multiple entries (vn_next != 0) - line 435."""
        parser = VersionParser(is_64bit=True)
        
        # Create strtab
        strtab = b'\x00libc.so.6\x00GLIBC_2.0\x00libm.so.6\x00GLIBC_2.1\x00'
        # libc.so.6 at offset 1
        # GLIBC_2.0 at offset 11
        # libm.so.6 at offset 21
        # GLIBC_2.1 at offset 31
        
        # Two verneed entries, first with vn_next != 0
        # Entry 1: file=libc.so.6, one aux entry
        # Elfxx_Verneed: vn_version, vn_cnt, vn_file, vn_aux, vn_next
        entry1_aux = struct.pack('<IIHHI',
            0x12345678,  # vna_hash
            0,           # vna_flags
            2,           # vna_other (version index)
            11,          # vna_name (GLIBC_2.0 at offset 11)
            0            # vna_next (no more aux)
        )
        entry1 = struct.pack('<HHIII',
            1,           # vn_version
            1,           # vn_cnt
            1,           # vn_file (libc.so.6 at offset 1)
            16,          # vn_aux (offset to aux relative to entry start)
            16 + len(entry1_aux)  # vn_next points to next entry
        )
        
        # Entry 2: file=libm.so.6
        entry2_aux = struct.pack('<IIHHI',
            0x87654321,  # vna_hash
            0,           # vna_flags
            3,           # vna_other
            31,          # vna_name (GLIBC_2.1)
            0            # vna_next
        )
        entry2 = struct.pack('<HHIII',
            1,           # vn_version
            1,           # vn_cnt
            21,          # vn_file (libm.so.6)
            16,          # vn_aux
            0            # vn_next (last entry)
        )
        
        data = entry1 + entry1_aux + entry2 + entry2_aux
        
        result = parser.parse_verneed(data, strtab)
        
        assert len(result) == 2
        assert result[0].vn_file == "libc.so.6"
        assert result[1].vn_file == "libm.so.6"
    
    def test_compare_versions_no_regex_match(self):
        """Test compare_versions with version that doesn't match regex - line 581."""
        matcher = VersionMatcher()
        
        # Versions with special characters that won't match the regex
        result = matcher.compare_versions("!!invalid!!", "##other##")
        # Should do string comparison fallback
        assert result in (-1, 0, 1)
        
        # Same invalid version
        assert matcher.compare_versions("!!a!!", "!!a!!") == 0
    
    def test_compare_versions_shorter_with_nonzero_extra(self):
        """Test compare_versions where shorter version is less due to non-zero extras - line 602."""
        matcher = VersionMatcher()
        
        # GLIBC_2.0 vs GLIBC_2.0.1 - first is shorter and 2nd has non-zero extra
        result = matcher.compare_versions("GLIBC_2.0", "GLIBC_2.0.1")
        assert result == -1  # 2.0 < 2.0.1
    
    def test_version_report_with_unsatisfied(self):
        """Test get_version_report with unsatisfied requirements - lines 956-960."""
        manager = LibraryVersionManager()
        
        # Library with requirements that cannot be satisfied
        lib = LibraryVersion(name="app.so")
        lib.requirements.append(VersionNeed(
            vn_version=1,
            vn_cnt=1,
            vn_file="missing.so",
            entries=[VersionNeededAux(
                vna_hash=123,
                vna_flags=VER_FLG.BASE,
                vna_other=2,
                name="MISSING_1.0"
            )]
        ))
        manager.matcher.register_library(lib)
        manager._libraries["app.so"] = lib
        
        report = manager.get_version_report()
        
        assert "Unsatisfied Requirements" in report
        assert "missing.so" in report
        assert "MISSING_1.0" in report
    
    def test_resolver_with_mock_matches(self):
        """Test resolver when _find_symbol_versions returns matches - lines 767+."""
        matcher = VersionMatcher()
        lib = LibraryVersion(name="libc.so.6")
        matcher.register_library(lib)
        
        resolver = VersionedSymbolResolver(matcher)
        
        # Mock _find_symbol_versions to return actual matches
        original_find = resolver._find_symbol_versions
        
        def mock_find(symbol, lib):
            if symbol == "malloc":
                return [(0x1000, "GLIBC_2.0"), (0x2000, "GLIBC_2.17")]
            return []
        
        resolver._find_symbol_versions = mock_find
        
        # Test resolve with matches (no required version -> get default)
        result = resolver.resolve("malloc")
        assert result is not None
        assert result[0] in (0x1000, 0x2000)
        assert result[1] == "libc.so.6"
        
        # Test resolve with specific version
        result = resolver.resolve("malloc", required_version="GLIBC_2.17")
        assert result is not None
        assert result[0] == 0x2000
        assert result[2] == "GLIBC_2.17"
        
        # Test resolve_all
        results = resolver.resolve_all("malloc")
        assert len(results) == 2
        
        # Restore
        resolver._find_symbol_versions = original_find
    
    def test_resolver_get_default_version(self):
        """Test _get_default_version with various match configurations."""
        matcher = VersionMatcher()
        resolver = VersionedSymbolResolver(matcher)
        
        # Empty matches
        assert resolver._get_default_version([]) is None
        
        # Single match
        result = resolver._get_default_version([(0x1000, "V1.0")])
        assert result == (0x1000, "V1.0")
        
        # Multiple matches - should return first (or based on sorting)
        result = resolver._get_default_version([
            (0x1000, "V1.0"),
            (0x2000, "V2.0")
        ])
        assert result is not None
    
    def test_resolver_lib_not_in_matcher(self):
        """Test resolver when search lib is not registered (lines 767, 810)."""
        matcher = VersionMatcher()
        # Register only lib1
        lib1 = LibraryVersion(name="lib1")
        matcher.register_library(lib1)
        
        resolver = VersionedSymbolResolver(matcher)
        
        # Search for libs that don't exist - should trigger 'continue' branches
        # lib2 and lib3 are NOT registered, so get_library returns None
        result = resolver.resolve("symbol", search_libs=["lib2", "lib3"])
        assert result is None  # Line 767 hit - continue when lib not found
        
        # Same for resolve_all
        results = resolver.resolve_all("symbol", search_libs=["lib2", "lib3"])
        assert results == []  # Line 810 hit - continue when lib not found

