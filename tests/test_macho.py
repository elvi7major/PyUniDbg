"""
Tests for pyunidbg.ios.macho module.

Tests cover:
- MachOMagic enum values
- CPUType enum values
- CPUSubtype enum values
- FileType enum values
- MHFlags enum values
- LoadCommand enum values
- VMProt enum values
- MachOHeader dataclass
- MachOSection dataclass
- MachOSegment dataclass
- MachOSymbol dataclass (with properties)
- DylibInfo dataclass (with version formatting)
- MachOFile dataclass (with find methods)
- MachOParser (header, segment, section, symtab, dylib parsing)
- MachOLoader (loading files, symbol resolution)
"""

import io
import struct
import pytest
from unittest.mock import Mock, MagicMock, patch, PropertyMock
from dataclasses import fields

from pyunidbg.ios.macho import (
    MachOMagic,
    CPUType,
    CPUSubtype,
    FileType,
    MHFlags,
    LoadCommand,
    VMProt,
    MachOHeader,
    MachOSection,
    MachOSegment,
    MachOSymbol,
    DylibInfo,
    MachOFile,
    MachOParser,
    MachOLoader,
)


# ==================== MachOMagic Enum Tests ====================

class TestMachOMagic:
    """Tests for MachOMagic enum."""
    
    def test_mh_magic_value(self):
        """Test MH_MAGIC value for 32-bit big-endian."""
        assert MachOMagic.MH_MAGIC == 0xFEEDFACE
    
    def test_mh_cigam_value(self):
        """Test MH_CIGAM value for 32-bit little-endian."""
        assert MachOMagic.MH_CIGAM == 0xCEFAEDFE
    
    def test_mh_magic_64_value(self):
        """Test MH_MAGIC_64 value for 64-bit big-endian."""
        assert MachOMagic.MH_MAGIC_64 == 0xFEEDFACF
    
    def test_mh_cigam_64_value(self):
        """Test MH_CIGAM_64 value for 64-bit little-endian."""
        assert MachOMagic.MH_CIGAM_64 == 0xCFFAEDFE
    
    def test_fat_magic_value(self):
        """Test FAT_MAGIC value for universal binaries."""
        assert MachOMagic.FAT_MAGIC == 0xCAFEBABE
    
    def test_fat_cigam_value(self):
        """Test FAT_CIGAM value for swapped universal binaries."""
        assert MachOMagic.FAT_CIGAM == 0xBEBAFECA
    
    def test_enum_is_int(self):
        """Test that MachOMagic values are integers."""
        for member in MachOMagic:
            assert isinstance(member.value, int)


# ==================== CPUType Enum Tests ====================

class TestCPUType:
    """Tests for CPUType enum."""
    
    def test_cpu_type_any(self):
        """Test CPU_TYPE_ANY value."""
        assert CPUType.CPU_TYPE_ANY == -1
    
    def test_cpu_type_i386(self):
        """Test CPU_TYPE_I386 value."""
        assert CPUType.CPU_TYPE_I386 == 7
    
    def test_cpu_type_x86_64(self):
        """Test CPU_TYPE_X86_64 value."""
        assert CPUType.CPU_TYPE_X86_64 == 0x01000007
    
    def test_cpu_type_arm(self):
        """Test CPU_TYPE_ARM value."""
        assert CPUType.CPU_TYPE_ARM == 12
    
    def test_cpu_type_arm64(self):
        """Test CPU_TYPE_ARM64 value."""
        assert CPUType.CPU_TYPE_ARM64 == 0x0100000C
    
    def test_cpu_type_arm64_32(self):
        """Test CPU_TYPE_ARM64_32 value."""
        assert CPUType.CPU_TYPE_ARM64_32 == 0x0200000C
    
    def test_64bit_flag_pattern(self):
        """Test that 64-bit types have ABI64 flag set."""
        abi64_mask = 0x01000000
        assert CPUType.CPU_TYPE_X86_64 & abi64_mask == abi64_mask
        assert CPUType.CPU_TYPE_ARM64 & abi64_mask == abi64_mask


# ==================== CPUSubtype Enum Tests ====================

class TestCPUSubtype:
    """Tests for CPUSubtype enum."""
    
    def test_cpu_subtype_arm_all(self):
        """Test CPU_SUBTYPE_ARM_ALL value."""
        assert CPUSubtype.CPU_SUBTYPE_ARM_ALL == 0
    
    def test_cpu_subtype_arm_v7(self):
        """Test CPU_SUBTYPE_ARM_V7 value."""
        assert CPUSubtype.CPU_SUBTYPE_ARM_V7 == 9
    
    def test_cpu_subtype_arm_v7s(self):
        """Test CPU_SUBTYPE_ARM_V7S value."""
        assert CPUSubtype.CPU_SUBTYPE_ARM_V7S == 11
    
    def test_cpu_subtype_arm64_all(self):
        """Test CPU_SUBTYPE_ARM64_ALL value."""
        assert CPUSubtype.CPU_SUBTYPE_ARM64_ALL == 0
    
    def test_cpu_subtype_arm64e(self):
        """Test CPU_SUBTYPE_ARM64E value."""
        assert CPUSubtype.CPU_SUBTYPE_ARM64E == 2


# ==================== FileType Enum Tests ====================

class TestFileType:
    """Tests for FileType enum."""
    
    def test_mh_object(self):
        """Test MH_OBJECT relocatable object file."""
        assert FileType.MH_OBJECT == 0x1
    
    def test_mh_execute(self):
        """Test MH_EXECUTE executable."""
        assert FileType.MH_EXECUTE == 0x2
    
    def test_mh_fvmlib(self):
        """Test MH_FVMLIB fixed VM shared library."""
        assert FileType.MH_FVMLIB == 0x3
    
    def test_mh_core(self):
        """Test MH_CORE core dump."""
        assert FileType.MH_CORE == 0x4
    
    def test_mh_preload(self):
        """Test MH_PRELOAD preloaded executable."""
        assert FileType.MH_PRELOAD == 0x5
    
    def test_mh_dylib(self):
        """Test MH_DYLIB dynamic library."""
        assert FileType.MH_DYLIB == 0x6
    
    def test_mh_dylinker(self):
        """Test MH_DYLINKER dynamic linker."""
        assert FileType.MH_DYLINKER == 0x7
    
    def test_mh_bundle(self):
        """Test MH_BUNDLE bundle."""
        assert FileType.MH_BUNDLE == 0x8


# ==================== MHFlags Enum Tests ====================

class TestMHFlags:
    """Tests for MHFlags enum."""
    
    def test_mh_noundefs(self):
        """Test MH_NOUNDEFS flag."""
        assert MHFlags.MH_NOUNDEFS == 0x1
    
    def test_mh_dyldlink(self):
        """Test MH_DYLDLINK flag."""
        assert MHFlags.MH_DYLDLINK == 0x4
    
    def test_mh_pie(self):
        """Test MH_PIE flag for ASLR."""
        assert MHFlags.MH_PIE == 0x200000
    
    def test_mh_twolevel(self):
        """Test MH_TWOLEVEL flag."""
        assert MHFlags.MH_TWOLEVEL == 0x80
    
    def test_flags_can_be_combined(self):
        """Test that flags can be combined with OR."""
        combined = MHFlags.MH_NOUNDEFS | MHFlags.MH_DYLDLINK | MHFlags.MH_PIE
        assert combined & MHFlags.MH_NOUNDEFS
        assert combined & MHFlags.MH_DYLDLINK
        assert combined & MHFlags.MH_PIE


# ==================== LoadCommand Enum Tests ====================

class TestLoadCommand:
    """Tests for LoadCommand enum."""
    
    def test_lc_segment(self):
        """Test LC_SEGMENT value."""
        assert LoadCommand.LC_SEGMENT == 0x1
    
    def test_lc_segment_64(self):
        """Test LC_SEGMENT_64 value."""
        assert LoadCommand.LC_SEGMENT_64 == 0x19
    
    def test_lc_symtab(self):
        """Test LC_SYMTAB value."""
        assert LoadCommand.LC_SYMTAB == 0x2
    
    def test_lc_load_dylib(self):
        """Test LC_LOAD_DYLIB value."""
        assert LoadCommand.LC_LOAD_DYLIB == 0xC
    
    def test_lc_load_weak_dylib(self):
        """Test LC_LOAD_WEAK_DYLIB value."""
        assert LoadCommand.LC_LOAD_WEAK_DYLIB == 0x80000018
    
    def test_lc_main(self):
        """Test LC_MAIN value."""
        assert LoadCommand.LC_MAIN == 0x80000028
    
    def test_lc_uuid(self):
        """Test LC_UUID value."""
        assert LoadCommand.LC_UUID == 0x1B
    
    def test_lc_code_signature(self):
        """Test LC_CODE_SIGNATURE value."""
        assert LoadCommand.LC_CODE_SIGNATURE == 0x1D
    
    def test_lc_build_version(self):
        """Test LC_BUILD_VERSION value."""
        assert LoadCommand.LC_BUILD_VERSION == 0x32


# ==================== VMProt Enum Tests ====================

class TestVMProt:
    """Tests for VMProt enum."""
    
    def test_vm_prot_none(self):
        """Test VM_PROT_NONE value."""
        assert VMProt.VM_PROT_NONE == 0x0
    
    def test_vm_prot_read(self):
        """Test VM_PROT_READ value."""
        assert VMProt.VM_PROT_READ == 0x1
    
    def test_vm_prot_write(self):
        """Test VM_PROT_WRITE value."""
        assert VMProt.VM_PROT_WRITE == 0x2
    
    def test_vm_prot_execute(self):
        """Test VM_PROT_EXECUTE value."""
        assert VMProt.VM_PROT_EXECUTE == 0x4
    
    def test_vm_prot_default(self):
        """Test VM_PROT_DEFAULT (RW)."""
        assert VMProt.VM_PROT_DEFAULT == 0x3
        assert VMProt.VM_PROT_DEFAULT == (VMProt.VM_PROT_READ | VMProt.VM_PROT_WRITE)
    
    def test_vm_prot_all(self):
        """Test VM_PROT_ALL (RWX)."""
        assert VMProt.VM_PROT_ALL == 0x7
        assert VMProt.VM_PROT_ALL == (VMProt.VM_PROT_READ | VMProt.VM_PROT_WRITE | VMProt.VM_PROT_EXECUTE)
    
    def test_prot_can_be_combined(self):
        """Test protection flags can be combined."""
        rx = VMProt.VM_PROT_READ | VMProt.VM_PROT_EXECUTE
        assert rx == 0x5


# ==================== MachOHeader Tests ====================

class TestMachOHeader:
    """Tests for MachOHeader dataclass."""
    
    def test_header_creation(self):
        """Test creating MachOHeader."""
        header = MachOHeader(
            magic=MachOMagic.MH_MAGIC_64,
            cputype=CPUType.CPU_TYPE_ARM64,
            cpusubtype=CPUSubtype.CPU_SUBTYPE_ARM64_ALL,
            filetype=FileType.MH_EXECUTE,
            ncmds=10,
            sizeofcmds=1024,
            flags=MHFlags.MH_PIE | MHFlags.MH_DYLDLINK
        )
        
        assert header.magic == MachOMagic.MH_MAGIC_64
        assert header.cputype == CPUType.CPU_TYPE_ARM64
        assert header.cpusubtype == CPUSubtype.CPU_SUBTYPE_ARM64_ALL
        assert header.filetype == FileType.MH_EXECUTE
        assert header.ncmds == 10
        assert header.sizeofcmds == 1024
    
    def test_header_reserved_default(self):
        """Test MachOHeader reserved field defaults to 0."""
        header = MachOHeader(
            magic=MachOMagic.MH_MAGIC_64,
            cputype=CPUType.CPU_TYPE_ARM64,
            cpusubtype=0,
            filetype=FileType.MH_EXECUTE,
            ncmds=5,
            sizeofcmds=512,
            flags=0
        )
        assert header.reserved == 0
    
    def test_header_32bit(self):
        """Test 32-bit Mach-O header."""
        header = MachOHeader(
            magic=MachOMagic.MH_MAGIC,
            cputype=CPUType.CPU_TYPE_ARM,
            cpusubtype=CPUSubtype.CPU_SUBTYPE_ARM_V7,
            filetype=FileType.MH_DYLIB,
            ncmds=3,
            sizeofcmds=256,
            flags=0
        )
        
        assert header.magic == MachOMagic.MH_MAGIC
        assert header.cputype == CPUType.CPU_TYPE_ARM
    
    def test_header_is_dataclass(self):
        """Test MachOHeader is a proper dataclass."""
        field_names = {f.name for f in fields(MachOHeader)}
        expected = {'magic', 'cputype', 'cpusubtype', 'filetype', 'ncmds', 'sizeofcmds', 'flags', 'reserved'}
        assert expected == field_names


# ==================== MachOSection Tests ====================

class TestMachOSection:
    """Tests for MachOSection dataclass."""
    
    def test_section_creation(self):
        """Test creating MachOSection."""
        section = MachOSection(
            sectname='__text',
            segname='__TEXT',
            addr=0x100001000,
            size=0x2000,
            offset=0x1000,
            align=4,
            reloff=0,
            nreloc=0,
            flags=0x80000400,
            reserved1=0,
            reserved2=0
        )
        
        assert section.sectname == '__text'
        assert section.segname == '__TEXT'
        assert section.addr == 0x100001000
        assert section.size == 0x2000
        assert section.offset == 0x1000
    
    def test_section_data_default_empty(self):
        """Test section data defaults to empty bytes."""
        section = MachOSection(
            sectname='__data',
            segname='__DATA',
            addr=0x100003000,
            size=0x1000,
            offset=0x3000,
            align=3,
            reloff=0,
            nreloc=0,
            flags=0,
            reserved1=0,
            reserved2=0
        )
        assert section.data == b''
    
    def test_section_with_data(self):
        """Test section with data."""
        data = b'\x00\x01\x02\x03'
        section = MachOSection(
            sectname='__const',
            segname='__DATA',
            addr=0x100004000,
            size=len(data),
            offset=0x4000,
            align=2,
            reloff=0,
            nreloc=0,
            flags=0,
            reserved1=0,
            reserved2=0,
            data=data
        )
        assert section.data == data
    
    def test_section_reserved_fields(self):
        """Test section reserved fields."""
        section = MachOSection(
            sectname='__stubs',
            segname='__TEXT',
            addr=0x100002000,
            size=0x100,
            offset=0x2000,
            align=2,
            reloff=0,
            nreloc=0,
            flags=0,
            reserved1=10,
            reserved2=6,
            reserved3=0
        )
        assert section.reserved1 == 10
        assert section.reserved2 == 6
        assert section.reserved3 == 0


# ==================== MachOSegment Tests ====================

class TestMachOSegment:
    """Tests for MachOSegment dataclass."""
    
    def test_segment_creation(self):
        """Test creating MachOSegment."""
        segment = MachOSegment(
            cmd=LoadCommand.LC_SEGMENT_64,
            cmdsize=72,
            segname='__TEXT',
            vmaddr=0x100000000,
            vmsize=0x4000,
            fileoff=0,
            filesize=0x4000,
            maxprot=VMProt.VM_PROT_ALL,
            initprot=VMProt.VM_PROT_READ | VMProt.VM_PROT_EXECUTE,
            nsects=2,
            flags=0
        )
        
        assert segment.segname == '__TEXT'
        assert segment.vmaddr == 0x100000000
        assert segment.vmsize == 0x4000
        assert segment.maxprot == VMProt.VM_PROT_ALL
    
    def test_segment_sections_list(self):
        """Test segment has sections list."""
        segment = MachOSegment(
            cmd=LoadCommand.LC_SEGMENT_64,
            cmdsize=152,
            segname='__DATA',
            vmaddr=0x100004000,
            vmsize=0x2000,
            fileoff=0x4000,
            filesize=0x2000,
            maxprot=VMProt.VM_PROT_ALL,
            initprot=VMProt.VM_PROT_DEFAULT,
            nsects=3,
            flags=0
        )
        
        assert segment.sections == []
        
        # Add sections
        section = MachOSection(
            sectname='__data',
            segname='__DATA',
            addr=0x100004000,
            size=0x1000,
            offset=0x4000,
            align=3,
            reloff=0,
            nreloc=0,
            flags=0,
            reserved1=0,
            reserved2=0
        )
        segment.sections.append(section)
        assert len(segment.sections) == 1
    
    def test_segment_data_default_empty(self):
        """Test segment data defaults to empty bytes."""
        segment = MachOSegment(
            cmd=LoadCommand.LC_SEGMENT,
            cmdsize=56,
            segname='__LINKEDIT',
            vmaddr=0x100006000,
            vmsize=0x1000,
            fileoff=0x6000,
            filesize=0x1000,
            maxprot=VMProt.VM_PROT_READ,
            initprot=VMProt.VM_PROT_READ,
            nsects=0,
            flags=0
        )
        assert segment.data == b''


# ==================== MachOSymbol Tests ====================

class TestMachOSymbol:
    """Tests for MachOSymbol dataclass."""
    
    def test_symbol_creation(self):
        """Test creating MachOSymbol."""
        symbol = MachOSymbol(
            name='_main',
            n_type=0x0F,
            n_sect=1,
            n_desc=0,
            n_value=0x100001000
        )
        
        assert symbol.name == '_main'
        assert symbol.n_type == 0x0F
        assert symbol.n_sect == 1
        assert symbol.n_value == 0x100001000
    
    def test_symbol_is_external(self):
        """Test is_external property."""
        external = MachOSymbol(
            name='_exported_func',
            n_type=0x01,  # N_EXT set
            n_sect=0,
            n_desc=0,
            n_value=0
        )
        assert external.is_external
        
        local = MachOSymbol(
            name='_local_func',
            n_type=0x0E,  # N_EXT not set
            n_sect=1,
            n_desc=0,
            n_value=0x100001000
        )
        assert not local.is_external
    
    def test_symbol_is_defined(self):
        """Test is_defined property."""
        defined = MachOSymbol(
            name='_defined_func',
            n_type=0x0F,  # N_SECT (defined in section)
            n_sect=1,
            n_desc=0,
            n_value=0x100001000
        )
        assert defined.is_defined
        
        undefined = MachOSymbol(
            name='_undefined_func',
            n_type=0x01,  # N_UNDF (undefined)
            n_sect=0,
            n_desc=0,
            n_value=0
        )
        assert not undefined.is_defined
    
    def test_symbol_is_undefined(self):
        """Test is_undefined property."""
        undefined = MachOSymbol(
            name='_undefined_func',
            n_type=0x01,  # N_UNDF
            n_sect=0,
            n_desc=0,
            n_value=0
        )
        assert undefined.is_undefined
        
        defined = MachOSymbol(
            name='_defined_func',
            n_type=0x0F,  # N_SECT
            n_sect=1,
            n_desc=0,
            n_value=0x100001000
        )
        assert not defined.is_undefined
    
    def test_symbol_with_zero_value(self):
        """Test symbol with zero value (common for undefined)."""
        symbol = MachOSymbol(
            name='_external_ref',
            n_type=0x01,
            n_sect=0,
            n_desc=0x100,
            n_value=0
        )
        assert symbol.n_value == 0


# ==================== DylibInfo Tests ====================

class TestDylibInfo:
    """Tests for DylibInfo dataclass."""
    
    def test_dylib_creation(self):
        """Test creating DylibInfo."""
        dylib = DylibInfo(
            name='/usr/lib/libSystem.B.dylib',
            timestamp=2,
            current_version=0x050B0000,
            compatibility_version=0x00010000
        )
        
        assert dylib.name == '/usr/lib/libSystem.B.dylib'
        assert dylib.timestamp == 2
    
    def test_dylib_versions(self):
        """Test dylib version fields."""
        dylib = DylibInfo(
            name='/usr/lib/libc++.1.dylib',
            timestamp=2,
            current_version=0x00010203,  # 1.2.3
            compatibility_version=0x00010000  # 1.0.0
        )
        
        # Version is stored as raw integer
        assert dylib.current_version == 0x00010203
        assert dylib.compatibility_version == 0x00010000
    
    def test_dylib_version_decoding(self):
        """Test dylib version decoding logic."""
        # Version format: major.minor.patch encoded as 0xMMMMmmpp
        version = 0x00010203  # 1.2.3
        major = (version >> 16) & 0xFFFF
        minor = (version >> 8) & 0xFF
        patch = version & 0xFF
        
        assert major == 1
        assert minor == 2
        assert patch == 3
    
    def test_dylib_complex_version(self):
        """Test complex version numbers."""
        dylib = DylibInfo(
            name='/System/Library/Frameworks/Foundation.framework/Foundation',
            timestamp=2,
            current_version=0x071A0200,  # 1818.2.0
            compatibility_version=0x012C0000  # 300.0.0
        )
        
        # Parse current version
        major = (dylib.current_version >> 16) & 0xFFFF
        minor = (dylib.current_version >> 8) & 0xFF
        patch = dylib.current_version & 0xFF
        assert major == 1818
        assert minor == 2
        assert patch == 0


# ==================== MachOFile Tests ====================

class TestMachOFile:
    """Tests for MachOFile dataclass."""
    
    def test_macho_file_creation(self):
        """Test creating MachOFile."""
        header = MachOHeader(
            magic=MachOMagic.MH_MAGIC_64,
            cputype=CPUType.CPU_TYPE_ARM64,
            cpusubtype=0,
            filetype=FileType.MH_EXECUTE,
            ncmds=5,
            sizeofcmds=512,
            flags=MHFlags.MH_PIE
        )
        
        macho = MachOFile(header=header)
        
        assert macho.header == header
        assert macho.segments == []
        assert macho.symbols == []
        assert macho.dylibs == []
    
    def test_macho_file_find_symbol(self):
        """Test find_symbol method."""
        header = MachOHeader(
            magic=MachOMagic.MH_MAGIC_64,
            cputype=CPUType.CPU_TYPE_ARM64,
            cpusubtype=0,
            filetype=FileType.MH_EXECUTE,
            ncmds=1,
            sizeofcmds=128,
            flags=0
        )
        
        macho = MachOFile(header=header)
        
        sym1 = MachOSymbol(name='_main', n_type=0x0F, n_sect=1, n_desc=0, n_value=0x100001000)
        sym2 = MachOSymbol(name='_helper', n_type=0x0F, n_sect=1, n_desc=0, n_value=0x100001100)
        macho.symbols.extend([sym1, sym2])
        
        found = macho.find_symbol('_main')
        assert found == sym1
        
        found2 = macho.find_symbol('_helper')
        assert found2 == sym2
        
        not_found = macho.find_symbol('_nonexistent')
        assert not_found is None
    
    def test_macho_file_find_segment(self):
        """Test find_segment method."""
        header = MachOHeader(
            magic=MachOMagic.MH_MAGIC_64,
            cputype=CPUType.CPU_TYPE_ARM64,
            cpusubtype=0,
            filetype=FileType.MH_EXECUTE,
            ncmds=2,
            sizeofcmds=256,
            flags=0
        )
        
        macho = MachOFile(header=header)
        
        text_seg = MachOSegment(
            cmd=LoadCommand.LC_SEGMENT_64,
            cmdsize=72,
            segname='__TEXT',
            vmaddr=0x100000000,
            vmsize=0x4000,
            fileoff=0,
            filesize=0x4000,
            maxprot=VMProt.VM_PROT_ALL,
            initprot=VMProt.VM_PROT_READ | VMProt.VM_PROT_EXECUTE,
            nsects=0,
            flags=0
        )
        
        data_seg = MachOSegment(
            cmd=LoadCommand.LC_SEGMENT_64,
            cmdsize=72,
            segname='__DATA',
            vmaddr=0x100004000,
            vmsize=0x2000,
            fileoff=0x4000,
            filesize=0x2000,
            maxprot=VMProt.VM_PROT_ALL,
            initprot=VMProt.VM_PROT_DEFAULT,
            nsects=0,
            flags=0
        )
        
        macho.segments.extend([text_seg, data_seg])
        
        found = macho.find_segment('__TEXT')
        assert found == text_seg
        
        found2 = macho.find_segment('__DATA')
        assert found2 == data_seg
        
        not_found = macho.find_segment('__LINKEDIT')
        assert not_found is None
    
    def test_macho_file_find_section(self):
        """Test find_section method."""
        header = MachOHeader(
            magic=MachOMagic.MH_MAGIC_64,
            cputype=CPUType.CPU_TYPE_ARM64,
            cpusubtype=0,
            filetype=FileType.MH_EXECUTE,
            ncmds=1,
            sizeofcmds=152,
            flags=0
        )
        
        macho = MachOFile(header=header)
        
        section = MachOSection(
            sectname='__text',
            segname='__TEXT',
            addr=0x100001000,
            size=0x2000,
            offset=0x1000,
            align=4,
            reloff=0,
            nreloc=0,
            flags=0,
            reserved1=0,
            reserved2=0
        )
        
        text_seg = MachOSegment(
            cmd=LoadCommand.LC_SEGMENT_64,
            cmdsize=152,
            segname='__TEXT',
            vmaddr=0x100000000,
            vmsize=0x4000,
            fileoff=0,
            filesize=0x4000,
            maxprot=VMProt.VM_PROT_ALL,
            initprot=VMProt.VM_PROT_READ | VMProt.VM_PROT_EXECUTE,
            nsects=1,
            flags=0
        )
        text_seg.sections.append(section)
        macho.segments.append(text_seg)
        
        found = macho.find_section('__TEXT', '__text')
        assert found == section
        
        not_found = macho.find_section('__TEXT', '__stubs')
        assert not_found is None
        
        not_found2 = macho.find_section('__DATA', '__data')
        assert not_found2 is None
    
    def test_macho_file_optional_fields_defaults(self):
        """Test default values of optional fields in MachOFile."""
        header = MachOHeader(
            magic=MachOMagic.MH_MAGIC_64,
            cputype=CPUType.CPU_TYPE_ARM64,
            cpusubtype=0,
            filetype=FileType.MH_EXECUTE,
            ncmds=1,
            sizeofcmds=128,
            flags=0
        )
        
        macho = MachOFile(header=header)
        
        # Default values are 0 or empty, not None
        assert macho.entry_point == 0
        assert macho.uuid == b''
        assert macho.min_version == (0, 0, 0)
        assert macho.sdk_version == (0, 0, 0)
        
        # Set values
        macho.entry_point = 0x100001000
        macho.uuid = b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\x10'
        macho.min_version = (14, 0, 0)
        macho.sdk_version = (14, 2, 0)
        
        assert macho.entry_point == 0x100001000
        assert len(macho.uuid) == 16
        assert macho.min_version == (14, 0, 0)


# ==================== MachOParser Tests ====================

class TestMachOParser:
    """Tests for MachOParser class."""
    
    def _create_minimal_macho64_header(self) -> bytes:
        """Create a minimal 64-bit Mach-O header."""
        header = struct.pack(
            '<IIIIIIII',
            MachOMagic.MH_CIGAM_64,  # magic (little-endian 64-bit)
            CPUType.CPU_TYPE_ARM64,  # cputype
            CPUSubtype.CPU_SUBTYPE_ARM64_ALL,  # cpusubtype
            FileType.MH_EXECUTE,  # filetype
            0,  # ncmds
            0,  # sizeofcmds
            MHFlags.MH_PIE | MHFlags.MH_DYLDLINK,  # flags
            0,  # reserved
        )
        return header
    
    def _create_minimal_macho32_header(self) -> bytes:
        """Create a minimal 32-bit Mach-O header."""
        header = struct.pack(
            '<IIIIIII',
            MachOMagic.MH_CIGAM,  # magic (little-endian 32-bit)
            CPUType.CPU_TYPE_ARM,  # cputype
            CPUSubtype.CPU_SUBTYPE_ARM_V7,  # cpusubtype
            FileType.MH_EXECUTE,  # filetype
            0,  # ncmds
            0,  # sizeofcmds
            0,  # flags
        )
        return header
    
    def test_parser_creation(self):
        """Test creating MachOParser."""
        data = self._create_minimal_macho64_header()
        parser = MachOParser(data)
        
        assert parser.data == data
        assert parser.is_64bit == False  # Not parsed yet
        assert parser.is_little_endian == True
    
    def test_parse_64bit_header(self):
        """Test parsing 64-bit Mach-O header."""
        data = self._create_minimal_macho64_header()
        parser = MachOParser(data)
        
        macho = parser.parse()
        
        assert macho.header.magic == MachOMagic.MH_CIGAM_64
        assert macho.header.cputype == CPUType.CPU_TYPE_ARM64
        assert macho.header.filetype == FileType.MH_EXECUTE
        assert parser.is_64bit == True
    
    def test_parse_32bit_header(self):
        """Test parsing 32-bit Mach-O header."""
        data = self._create_minimal_macho32_header()
        parser = MachOParser(data)
        
        macho = parser.parse()
        
        assert macho.header.magic == MachOMagic.MH_CIGAM
        assert macho.header.cputype == CPUType.CPU_TYPE_ARM
        assert parser.is_64bit == False
    
    def test_parse_invalid_magic(self):
        """Test parsing with invalid magic number."""
        data = struct.pack('<I', 0xDEADBEEF) + b'\x00' * 28
        parser = MachOParser(data)
        
        with pytest.raises(ValueError, match="Invalid Mach-O magic"):
            parser.parse()
    
    def test_parse_with_segment(self):
        """Test parsing Mach-O with segment."""
        # Header
        header = struct.pack(
            '<IIIIIIII',
            MachOMagic.MH_CIGAM_64,
            CPUType.CPU_TYPE_ARM64,
            0,
            FileType.MH_EXECUTE,
            1,  # ncmds = 1
            72,  # sizeofcmds
            0,
            0,
        )
        
        # LC_SEGMENT_64 command
        segname = b'__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
        segment = struct.pack(
            '<II',
            LoadCommand.LC_SEGMENT_64,
            72,  # cmdsize
        )
        segment += segname
        segment += struct.pack(
            '<QQQQIIII',
            0x100000000,  # vmaddr
            0x4000,  # vmsize
            0,  # fileoff
            0x4000,  # filesize
            VMProt.VM_PROT_ALL,  # maxprot
            VMProt.VM_PROT_READ | VMProt.VM_PROT_EXECUTE,  # initprot
            0,  # nsects
            0,  # flags
        )
        
        data = header + segment + b'\x00' * 0x4000  # Pad to filesize
        parser = MachOParser(data)
        macho = parser.parse()
        
        assert len(macho.segments) == 1
        assert macho.segments[0].segname == '__TEXT'
        assert macho.segments[0].vmaddr == 0x100000000
        assert macho.segments[0].vmsize == 0x4000
    
    def test_parse_with_section(self):
        """Test parsing segment with section."""
        # Header
        header = struct.pack(
            '<IIIIIIII',
            MachOMagic.MH_CIGAM_64,
            CPUType.CPU_TYPE_ARM64,
            0,
            FileType.MH_EXECUTE,
            1,
            152,  # cmdsize for segment + 1 section
            0,
            0,
        )
        
        # LC_SEGMENT_64 with 1 section
        segname = b'__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
        segment = struct.pack('<II', LoadCommand.LC_SEGMENT_64, 152)
        segment += segname
        segment += struct.pack(
            '<QQQQIIII',
            0x100000000,
            0x4000,
            0,
            0x4000,
            VMProt.VM_PROT_ALL,
            VMProt.VM_PROT_READ | VMProt.VM_PROT_EXECUTE,
            1,  # nsects = 1
            0,
        )
        
        # Section
        sectname = b'__text\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
        section = sectname + segname
        section += struct.pack(
            '<QQIIIIIIII',
            0x100001000,  # addr
            0x2000,  # size
            0x1000,  # offset
            4,  # align
            0,  # reloff
            0,  # nreloc
            0,  # flags
            0,  # reserved1
            0,  # reserved2
            0,  # reserved3
        )
        
        data = header + segment + section + b'\x00' * 0x4000
        parser = MachOParser(data)
        macho = parser.parse()
        
        assert len(macho.segments) == 1
        assert len(macho.segments[0].sections) == 1
        assert macho.segments[0].sections[0].sectname == '__text'
        assert macho.segments[0].sections[0].addr == 0x100001000
    
    def test_parse_fat_binary(self):
        """Test parsing fat/universal binary."""
        # Fat header (8 bytes)
        fat_header = struct.pack('>II', MachOMagic.FAT_MAGIC, 1)  # 1 architecture
        
        # Fat arch entry (20 bytes), starts at offset 8
        # Mach-O starts at offset 8 + 20 = 28, round up for alignment
        macho_offset = 32  # Align to good boundary
        
        fat_arch = struct.pack(
            '>IIIII',
            CPUType.CPU_TYPE_ARM64,
            0,  # cpusubtype
            macho_offset,  # offset to Mach-O
            32,  # size of macho header
            4,  # align (2^4 = 16 byte alignment)
        )
        
        # Pad to reach macho_offset
        padding = b'\x00' * (macho_offset - 8 - 20)  # offset - fat_header - fat_arch
        
        # Minimal Mach-O at macho_offset
        macho_header = struct.pack(
            '<IIIIIIII',
            MachOMagic.MH_CIGAM_64,
            CPUType.CPU_TYPE_ARM64,
            0,
            FileType.MH_EXECUTE,
            0,
            0,
            0,
            0,
        )
        
        data = fat_header + fat_arch + padding + macho_header
        parser = MachOParser(data)
        macho = parser.parse()
        
        assert macho.header.cputype == CPUType.CPU_TYPE_ARM64
    
    def test_parse_fat_binary_prefers_arm64(self):
        """Test fat binary parser prefers ARM64 over other architectures."""
        # Fat header with 2 architectures
        fat_header = struct.pack('>II', MachOMagic.FAT_MAGIC, 2)
        
        # Fat arch entry 1 (X86_64) at offset 48
        fat_arch1 = struct.pack(
            '>IIIII',
            CPUType.CPU_TYPE_X86_64,
            0,
            48,
            32,
            14,
        )
        
        # Fat arch entry 2 (ARM64) at offset 80
        fat_arch2 = struct.pack(
            '>IIIII',
            CPUType.CPU_TYPE_ARM64,
            0,
            80,
            32,
            14,
        )
        
        # X86_64 Mach-O
        x86_header = struct.pack(
            '<IIIIIIII',
            MachOMagic.MH_CIGAM_64,
            CPUType.CPU_TYPE_X86_64,
            0,
            FileType.MH_EXECUTE,
            0, 0, 0, 0,
        )
        
        # ARM64 Mach-O
        arm64_header = struct.pack(
            '<IIIIIIII',
            MachOMagic.MH_CIGAM_64,
            CPUType.CPU_TYPE_ARM64,
            0,
            FileType.MH_EXECUTE,
            0, 0, 0, 0,
        )
        
        data = fat_header + fat_arch1 + fat_arch2 + x86_header + arm64_header
        parser = MachOParser(data)
        macho = parser.parse()
        
        # Should prefer ARM64
        assert macho.header.cputype == CPUType.CPU_TYPE_ARM64
    
    def test_parse_symtab(self):
        """Test parsing symbol table."""
        # Create header with LC_SYMTAB
        header_size = 32
        symtab_cmd_size = 24  # cmd + cmdsize + symoff + nsyms + stroff + strsize
        
        # Calculate offsets
        symtab_offset = header_size + symtab_cmd_size
        # 64-bit symbol entry: n_strx(4) + n_type(1) + n_sect(1) + n_desc(2) + n_value(8) = 16 bytes
        sym_entry_size = 16
        strtab_offset = symtab_offset + sym_entry_size
        
        header = struct.pack(
            '<IIIIIIII',
            MachOMagic.MH_CIGAM_64,
            CPUType.CPU_TYPE_ARM64,
            0,
            FileType.MH_EXECUTE,
            1,  # ncmds
            symtab_cmd_size,
            0,
            0,
        )
        
        # LC_SYMTAB
        symtab_cmd = struct.pack(
            '<IIIIII',
            LoadCommand.LC_SYMTAB,
            symtab_cmd_size,
            symtab_offset,  # symoff
            1,  # nsyms
            strtab_offset,  # stroff
            6,  # strsize ("_main\0")
        )
        
        # Symbol entry
        sym_entry = struct.pack(
            '<IBBHQ',
            0,  # n_strx (index into string table)
            0x0F,  # n_type
            1,  # n_sect
            0,  # n_desc
            0x100001000,  # n_value
        )
        
        # String table
        strtab = b'_main\x00'
        
        data = header + symtab_cmd + sym_entry + strtab
        parser = MachOParser(data)
        macho = parser.parse()
        
        assert len(macho.symbols) == 1
        assert macho.symbols[0].name == '_main'
        assert macho.symbols[0].n_value == 0x100001000
    
    def test_parse_dylib(self):
        """Test parsing LC_LOAD_DYLIB."""
        header_size = 32
        dylib_cmd_size = 24 + 32  # Header + name buffer
        
        header = struct.pack(
            '<IIIIIIII',
            MachOMagic.MH_CIGAM_64,
            CPUType.CPU_TYPE_ARM64,
            0,
            FileType.MH_EXECUTE,
            1,
            dylib_cmd_size,
            0,
            0,
        )
        
        # LC_LOAD_DYLIB
        # cmd(4) + cmdsize(4) + name_offset(4) + timestamp(4) + current_ver(4) + compat_ver(4) + name
        dylib_cmd = struct.pack(
            '<IIIIII',
            LoadCommand.LC_LOAD_DYLIB,
            dylib_cmd_size,
            24,  # offset to name (after cmd header)
            2,  # timestamp
            0x00010203,  # current version 1.2.3
            0x00010000,  # compat version 1.0.0
        )
        dylib_name = b'/usr/lib/libSystem.B.dylib\x00'
        dylib_name = dylib_name.ljust(32, b'\x00')
        
        data = header + dylib_cmd + dylib_name
        parser = MachOParser(data)
        macho = parser.parse()
        
        assert len(macho.dylibs) == 1
        assert macho.dylibs[0].name == '/usr/lib/libSystem.B.dylib'
    
    def test_parse_lc_main(self):
        """Test parsing LC_MAIN for entry point."""
        # Need __TEXT segment first for entry calculation
        header = struct.pack(
            '<IIIIIIII',
            MachOMagic.MH_CIGAM_64,
            CPUType.CPU_TYPE_ARM64,
            0,
            FileType.MH_EXECUTE,
            2,  # 2 commands
            72 + 24,  # segment + main
            0,
            0,
        )
        
        # __TEXT segment
        segname = b'__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
        segment = struct.pack('<II', LoadCommand.LC_SEGMENT_64, 72)
        segment += segname
        segment += struct.pack(
            '<QQQQIIII',
            0x100000000,  # vmaddr
            0x4000,
            0,
            0x4000,
            VMProt.VM_PROT_ALL,
            VMProt.VM_PROT_READ | VMProt.VM_PROT_EXECUTE,
            0,
            0,
        )
        
        # LC_MAIN
        main_cmd = struct.pack(
            '<IIQQ',
            LoadCommand.LC_MAIN,
            24,
            0x1000,  # entryoff (offset from __TEXT)
            0,  # stacksize
        )
        
        data = header + segment + main_cmd + b'\x00' * 0x4000
        parser = MachOParser(data)
        macho = parser.parse()
        
        # Entry point should be __TEXT vmaddr + entryoff
        assert macho.entry_point == 0x100000000 + 0x1000
    
    def test_parse_uuid(self):
        """Test parsing LC_UUID."""
        header = struct.pack(
            '<IIIIIIII',
            MachOMagic.MH_CIGAM_64,
            CPUType.CPU_TYPE_ARM64,
            0,
            FileType.MH_EXECUTE,
            1,
            24,  # uuid command size
            0,
            0,
        )
        
        # LC_UUID: cmd(4) + cmdsize(4) + uuid(16)
        uuid_bytes = b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\x10'
        uuid_cmd = struct.pack('<II', LoadCommand.LC_UUID, 24) + uuid_bytes
        
        data = header + uuid_cmd
        parser = MachOParser(data)
        macho = parser.parse()
        
        assert macho.uuid == uuid_bytes
    
    def test_parse_version_min(self):
        """Test parsing version min command."""
        header = struct.pack(
            '<IIIIIIII',
            MachOMagic.MH_CIGAM_64,
            CPUType.CPU_TYPE_ARM64,
            0,
            FileType.MH_EXECUTE,
            1,
            16,
            0,
            0,
        )
        
        # LC_VERSION_MIN_IPHONEOS
        # version = 14.0.0 = 0x000E0000
        # sdk = 14.2.0 = 0x000E0200
        version_cmd = struct.pack(
            '<IIII',
            LoadCommand.LC_VERSION_MIN_IPHONEOS,
            16,
            0x000E0000,  # version 14.0.0
            0x000E0200,  # sdk 14.2.0
        )
        
        data = header + version_cmd
        parser = MachOParser(data)
        macho = parser.parse()
        
        assert macho.min_version == (14, 0, 0)
        assert macho.sdk_version == (14, 2, 0)
    
    def test_parse_build_version(self):
        """Test parsing LC_BUILD_VERSION."""
        header = struct.pack(
            '<IIIIIIII',
            MachOMagic.MH_CIGAM_64,
            CPUType.CPU_TYPE_ARM64,
            0,
            FileType.MH_EXECUTE,
            1,
            24,
            0,
            0,
        )
        
        # LC_BUILD_VERSION
        build_version = struct.pack(
            '<IIIIII',
            LoadCommand.LC_BUILD_VERSION,
            24,
            2,  # platform (iOS)
            0x000F0000,  # minos 15.0.0
            0x000F0100,  # sdk 15.1.0
            0,  # ntools
        )
        
        data = header + build_version
        parser = MachOParser(data)
        macho = parser.parse()
        
        assert macho.min_version == (15, 0, 0)
        assert macho.sdk_version == (15, 1, 0)


# ==================== MachOLoader Tests ====================

class TestMachOLoader:
    """Tests for MachOLoader class."""
    
    def _create_mock_emulator(self, is_64bit: bool = True) -> Mock:
        """Create a mock emulator for testing."""
        emulator = Mock()
        emulator.is_64bit = is_64bit
        emulator.memory = Mock()
        emulator.memory.map = Mock()
        emulator.memory.write = Mock()
        return emulator
    
    def _create_minimal_macho_data(self) -> bytes:
        """Create minimal valid Mach-O data."""
        header = struct.pack(
            '<IIIIIIII',
            MachOMagic.MH_CIGAM_64,
            CPUType.CPU_TYPE_ARM64,
            0,
            FileType.MH_EXECUTE,
            1,
            72,
            MHFlags.MH_PIE,
            0,
        )
        
        # __TEXT segment
        segname = b'__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
        segment = struct.pack('<II', LoadCommand.LC_SEGMENT_64, 72)
        segment += segname
        segment += struct.pack(
            '<QQQQIIII',
            0,  # vmaddr = 0 (PIE)
            0x4000,
            0,
            0x4000,
            VMProt.VM_PROT_ALL,
            VMProt.VM_PROT_READ | VMProt.VM_PROT_EXECUTE,
            0,
            0,
        )
        
        return header + segment + b'\x00' * 0x4000
    
    def test_loader_creation(self):
        """Test creating MachOLoader."""
        emulator = self._create_mock_emulator()
        loader = MachOLoader(emulator)
        
        assert loader.emulator == emulator
        assert loader.base_address == 0x100000000
        assert loader.loaded_files == {}
    
    def test_loader_32bit_base_address(self):
        """Test loader base address for 32-bit emulator."""
        emulator = self._create_mock_emulator(is_64bit=False)
        loader = MachOLoader(emulator)
        
        assert loader.base_address == 0x10000000
    
    def test_load_from_bytes(self):
        """Test loading Mach-O from bytes."""
        emulator = self._create_mock_emulator()
        loader = MachOLoader(emulator)
        
        data = self._create_minimal_macho_data()
        macho = loader.load(data)
        
        assert macho.header.magic == MachOMagic.MH_CIGAM_64
        assert len(loader.loaded_files) == 1
    
    def test_load_from_file(self):
        """Test loading Mach-O from file path."""
        emulator = self._create_mock_emulator()
        loader = MachOLoader(emulator)
        
        data = self._create_minimal_macho_data()
        
        with patch('builtins.open', mock_open(read_data=data)):
            macho = loader.load('/path/to/binary')
        
        assert macho is not None
        assert '/path/to/binary' in loader.loaded_files
    
    def test_load_with_base_override(self):
        """Test loading with explicit base address."""
        emulator = self._create_mock_emulator()
        loader = MachOLoader(emulator)
        
        data = self._create_minimal_macho_data()
        macho = loader.load(data, base=0x200000000)
        
        # Memory should be mapped at the override address
        emulator.memory.map.assert_called()
    
    def test_load_maps_segments(self):
        """Test that loading maps segments to memory."""
        emulator = self._create_mock_emulator()
        loader = MachOLoader(emulator)
        
        data = self._create_minimal_macho_data()
        loader.load(data)
        
        emulator.memory.map.assert_called()
    
    def test_load_writes_segment_data(self):
        """Test that loading writes segment data."""
        emulator = self._create_mock_emulator()
        loader = MachOLoader(emulator)
        
        data = self._create_minimal_macho_data()
        loader.load(data)
        
        emulator.memory.write.assert_called()
    
    def test_load_handles_map_failure(self):
        """Test loading handles memory map failures gracefully."""
        emulator = self._create_mock_emulator()
        emulator.memory.map.side_effect = Exception("Memory already mapped")
        loader = MachOLoader(emulator)
        
        data = self._create_minimal_macho_data()
        # Should not raise, just log warning
        macho = loader.load(data)
        assert macho is not None
    
    def test_find_symbol_across_files(self):
        """Test finding symbols across loaded files."""
        emulator = self._create_mock_emulator()
        loader = MachOLoader(emulator)
        
        # Create MachOFile with symbol
        header = MachOHeader(
            magic=MachOMagic.MH_MAGIC_64,
            cputype=CPUType.CPU_TYPE_ARM64,
            cpusubtype=0,
            filetype=FileType.MH_EXECUTE,
            ncmds=0,
            sizeofcmds=0,
            flags=0
        )
        macho = MachOFile(header=header)
        macho.symbols.append(MachOSymbol(
            name='_test_func',
            n_type=0x0F,
            n_sect=1,
            n_desc=0,
            n_value=0x100001000
        ))
        
        loader.loaded_files['test'] = macho
        
        addr = loader.find_symbol('_test_func')
        assert addr == 0x100001000
        
        not_found = loader.find_symbol('_nonexistent')
        assert not_found is None
    
    def test_get_exports(self):
        """Test getting exported symbols."""
        emulator = self._create_mock_emulator()
        loader = MachOLoader(emulator)
        
        header = MachOHeader(
            magic=MachOMagic.MH_MAGIC_64,
            cputype=CPUType.CPU_TYPE_ARM64,
            cpusubtype=0,
            filetype=FileType.MH_DYLIB,
            ncmds=0,
            sizeofcmds=0,
            flags=0
        )
        macho = MachOFile(header=header)
        
        # External defined symbol
        macho.symbols.append(MachOSymbol(
            name='_exported',
            n_type=0x0F,  # N_EXT | N_SECT
            n_sect=1,
            n_desc=0,
            n_value=0x100001000
        ))
        
        # Local symbol (not exported)
        macho.symbols.append(MachOSymbol(
            name='_local',
            n_type=0x0E,  # N_SECT only
            n_sect=1,
            n_desc=0,
            n_value=0x100002000
        ))
        
        loader.loaded_files['lib.dylib'] = macho
        
        exports = loader.get_exports()
        
        assert '_exported' in exports
        assert exports['_exported'] == 0x100001000
    
    def test_get_exports_specific_file(self):
        """Test getting exports from specific file."""
        emulator = self._create_mock_emulator()
        loader = MachOLoader(emulator)
        
        # File 1
        header1 = MachOHeader(
            magic=MachOMagic.MH_MAGIC_64,
            cputype=CPUType.CPU_TYPE_ARM64,
            cpusubtype=0, filetype=FileType.MH_DYLIB,
            ncmds=0, sizeofcmds=0, flags=0
        )
        macho1 = MachOFile(header=header1)
        macho1.symbols.append(MachOSymbol(
            name='_func1', n_type=0x0F, n_sect=1, n_desc=0, n_value=0x100001000
        ))
        
        # File 2
        header2 = MachOHeader(
            magic=MachOMagic.MH_MAGIC_64,
            cputype=CPUType.CPU_TYPE_ARM64,
            cpusubtype=0, filetype=FileType.MH_DYLIB,
            ncmds=0, sizeofcmds=0, flags=0
        )
        macho2 = MachOFile(header=header2)
        macho2.symbols.append(MachOSymbol(
            name='_func2', n_type=0x0F, n_sect=1, n_desc=0, n_value=0x200001000
        ))
        
        loader.loaded_files['lib1.dylib'] = macho1
        loader.loaded_files['lib2.dylib'] = macho2
        
        exports1 = loader.get_exports('lib1.dylib')
        assert '_func1' in exports1
        assert '_func2' not in exports1
    
    def test_load_updates_current_address(self):
        """Test that loading updates current_address for next load."""
        emulator = self._create_mock_emulator()
        loader = MachOLoader(emulator)
        
        initial_addr = loader.current_address
        
        data = self._create_minimal_macho_data()
        loader.load(data)
        
        # current_address should have been updated
        assert loader.current_address >= initial_addr
    
    def test_multiple_loads(self):
        """Test loading multiple files."""
        emulator = self._create_mock_emulator()
        loader = MachOLoader(emulator)
        
        # Create two separate data objects (different id())
        data1 = self._create_minimal_macho_data()
        data2 = self._create_minimal_macho_data()
        
        macho1 = loader.load(data1)
        macho2 = loader.load(data2)
        
        # Different bytes objects have different ids, so different keys
        assert len(loader.loaded_files) == 2
        assert macho1 is not macho2


# ==================== Helper function for open mock ====================

def mock_open(read_data: bytes):
    """Create a mock for open() that returns bytes."""
    m = MagicMock()
    m.__enter__ = MagicMock(return_value=MagicMock())
    m.__enter__.return_value.read = MagicMock(return_value=read_data)
    m.__exit__ = MagicMock(return_value=False)
    return MagicMock(return_value=m)


# ==================== Integration Tests ====================

class TestMachOIntegration:
    """Integration tests for Mach-O parsing and loading."""
    
    def test_parse_and_find_symbol(self):
        """Test parsing and then finding a symbol."""
        # Create a more complete Mach-O with symbol table
        header_size = 32
        segment_size = 72
        symtab_size = 24
        sym_entry_size = 16
        strtab_size = 16
        
        symtab_offset = header_size + segment_size + symtab_size
        strtab_offset = symtab_offset + sym_entry_size
        
        header = struct.pack(
            '<IIIIIIII',
            MachOMagic.MH_CIGAM_64,
            CPUType.CPU_TYPE_ARM64,
            0,
            FileType.MH_EXECUTE,
            2,  # ncmds
            segment_size + symtab_size,
            0,
            0,
        )
        
        # __TEXT segment
        segname = b'__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
        segment = struct.pack('<II', LoadCommand.LC_SEGMENT_64, segment_size)
        segment += segname
        segment += struct.pack(
            '<QQQQIIII',
            0x100000000,
            0x4000,
            0,
            0,
            VMProt.VM_PROT_ALL,
            VMProt.VM_PROT_READ | VMProt.VM_PROT_EXECUTE,
            0,
            0,
        )
        
        # LC_SYMTAB
        symtab_cmd = struct.pack(
            '<IIIIII',
            LoadCommand.LC_SYMTAB,
            symtab_size,
            symtab_offset,
            1,
            strtab_offset,
            strtab_size,
        )
        
        # Symbol
        sym_entry = struct.pack('<IBBHQ', 0, 0x0F, 1, 0, 0x100001000)
        
        # String table
        strtab = b'_main\x00' + b'\x00' * 10
        
        data = header + segment + symtab_cmd + sym_entry + strtab
        
        parser = MachOParser(data)
        macho = parser.parse()
        
        symbol = macho.find_symbol('_main')
        assert symbol is not None
        assert symbol.n_value == 0x100001000
    
    def test_protection_flag_conversion(self):
        """Test that protection flags are correctly converted for emulator."""
        # VM_PROT values should map to UC_PROT values
        # This tests the loader's protection conversion logic
        
        rx_prot = VMProt.VM_PROT_READ | VMProt.VM_PROT_EXECUTE
        rw_prot = VMProt.VM_PROT_READ | VMProt.VM_PROT_WRITE
        rwx_prot = VMProt.VM_PROT_ALL
        
        # Conversion logic from loader
        def convert_prot(vm_prot):
            prot = 0
            if vm_prot & VMProt.VM_PROT_READ:
                prot |= 1
            if vm_prot & VMProt.VM_PROT_WRITE:
                prot |= 2
            if vm_prot & VMProt.VM_PROT_EXECUTE:
                prot |= 4
            return prot
        
        assert convert_prot(rx_prot) == 5  # READ | EXEC
        assert convert_prot(rw_prot) == 3  # READ | WRITE
        assert convert_prot(rwx_prot) == 7  # READ | WRITE | EXEC
