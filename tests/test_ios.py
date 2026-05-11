"""Tests for iOS emulation functionality."""

import pytest
from unittest.mock import Mock, MagicMock, patch
from dataclasses import dataclass, field
from typing import Dict, List, Any, Optional, Tuple
from io import BytesIO
import struct

from pyunidbg.ios.macho import (
    MachOHeader, MachOSegment, MachOSection, MachOSymbol,
    MachOMagic, CPUType, FileType, MHFlags, LoadCommand, VMProt,
    DylibInfo, MachOFile, MachOParser
)
from pyunidbg.ios.emulator import iOSMemoryLayout, LoadedImage, DyldEmulator, iOSEmulator
from pyunidbg.ios.objc import (
    TypeEncoding, ObjCIvar, ObjCMethod, ObjCProperty, ObjCProtocol,
    ObjCClass, ObjCObject, ObjCSelector, ObjCBlock, ObjCRuntime
)
from pyunidbg.ios.syscall import (
    BSDSyscall, MachTrap, Errno, DarwinSyscallState, DarwinSyscallHandler
)


# ==================== Mock Classes ====================

class MockMemory:
    """Mock memory for testing."""
    def __init__(self):
        self.data: Dict[int, bytes] = {}
        self.next_addr = 0x100000000
        self.strings: Dict[int, str] = {}
        
    def read(self, addr: int, size: int) -> bytes:
        return self.data.get(addr, b'\x00' * size)[:size]
    
    def write(self, addr: int, data: bytes) -> None:
        self.data[addr] = data
        
    def read_string(self, addr: int) -> str:
        return self.strings.get(addr, "")
        
    def read_ptr(self, addr: int) -> int:
        data = self.read(addr, 8)
        if len(data) >= 8:
            return struct.unpack('<Q', data)[0]
        return 0
    
    def alloc(self, size: int) -> int:
        addr = self.next_addr
        self.next_addr += (size + 0xFFF) & ~0xFFF
        return addr
        
    def map(self, addr: int, size: int, prot: int = 7) -> None:
        pass
    
    def allocate(self, size: int, prot: int = 7) -> int:
        return self.alloc(size)


class MockEmulator:
    """Mock emulator for testing."""
    def __init__(self, is_64bit: bool = True):
        self.memory = MockMemory()
        self.is_64bit = is_64bit
        self.uc = MagicMock()
        self._regs = {}
        self.pointer_size = 8 if is_64bit else 4
        
    def reg_read(self, reg: int) -> int:
        return self._regs.get(reg, 0)
    
    def reg_write(self, reg: int, value: int) -> None:
        self._regs[reg] = value
        
    def call(self, addr: int, *args) -> int:
        return 0
        
    def add_interrupt_handler(self, handler) -> None:
        pass


# ==================== Mach-O Enum Tests ====================

class TestMachOMagic:
    """Test MachOMagic enum values."""
    
    def test_mh_magic_32bit(self):
        """Test 32-bit magic value."""
        assert MachOMagic.MH_MAGIC == 0xFEEDFACE
        
    def test_mh_cigam_32bit(self):
        """Test 32-bit cigam (byte-swapped) value."""
        assert MachOMagic.MH_CIGAM == 0xCEFAEDFE
        
    def test_mh_magic_64bit(self):
        """Test 64-bit magic value."""
        assert MachOMagic.MH_MAGIC_64 == 0xFEEDFACF
        
    def test_mh_cigam_64bit(self):
        """Test 64-bit cigam value."""
        assert MachOMagic.MH_CIGAM_64 == 0xCFFAEDFE
        
    def test_fat_magic(self):
        """Test FAT binary magic value."""
        assert MachOMagic.FAT_MAGIC == 0xCAFEBABE
        
    def test_fat_cigam(self):
        """Test FAT binary cigam value."""
        assert MachOMagic.FAT_CIGAM == 0xBEBAFECA


class TestCPUType:
    """Test CPUType enum values."""
    
    def test_cpu_type_arm(self):
        """Test ARM CPU type."""
        assert CPUType.CPU_TYPE_ARM == 12
        
    def test_cpu_type_arm64(self):
        """Test ARM64 CPU type."""
        assert CPUType.CPU_TYPE_ARM64 == 0x0100000C
        
    def test_cpu_type_x86(self):
        """Test x86 CPU type."""
        assert CPUType.CPU_TYPE_X86 == 7
        
    def test_cpu_type_x86_64(self):
        """Test x86_64 CPU type."""
        assert CPUType.CPU_TYPE_X86_64 == 0x01000007


class TestFileType:
    """Test FileType enum values."""
    
    def test_mh_object(self):
        """Test MH_OBJECT file type."""
        assert FileType.MH_OBJECT == 1
        
    def test_mh_execute(self):
        """Test MH_EXECUTE file type."""
        assert FileType.MH_EXECUTE == 2
        
    def test_mh_dylib(self):
        """Test MH_DYLIB file type."""
        assert FileType.MH_DYLIB == 6
        
    def test_mh_bundle(self):
        """Test MH_BUNDLE file type."""
        assert FileType.MH_BUNDLE == 8
        
    def test_mh_dsym(self):
        """Test MH_DSYM file type."""
        assert FileType.MH_DSYM == 10


class TestMHFlags:
    """Test MHFlags enum values."""
    
    def test_mh_noundefs(self):
        """Test MH_NOUNDEFS flag."""
        assert MHFlags.MH_NOUNDEFS == 0x00000001
        
    def test_mh_dyldlink(self):
        """Test MH_DYLDLINK flag."""
        assert MHFlags.MH_DYLDLINK == 0x00000004
        
    def test_mh_pie(self):
        """Test MH_PIE flag."""
        assert MHFlags.MH_PIE == 0x00200000
        
    def test_mh_twolevel(self):
        """Test MH_TWOLEVEL flag."""
        assert MHFlags.MH_TWOLEVEL == 0x00000080


class TestLoadCommand:
    """Test LoadCommand enum values."""
    
    def test_lc_segment(self):
        """Test LC_SEGMENT command."""
        assert LoadCommand.LC_SEGMENT == 0x01
        
    def test_lc_segment_64(self):
        """Test LC_SEGMENT_64 command."""
        assert LoadCommand.LC_SEGMENT_64 == 0x19
        
    def test_lc_symtab(self):
        """Test LC_SYMTAB command."""
        assert LoadCommand.LC_SYMTAB == 0x02
        
    def test_lc_load_dylib(self):
        """Test LC_LOAD_DYLIB command."""
        assert LoadCommand.LC_LOAD_DYLIB == 0x0C
        
    def test_lc_main(self):
        """Test LC_MAIN command."""
        assert LoadCommand.LC_MAIN == 0x80000028
        
    def test_lc_uuid(self):
        """Test LC_UUID command."""
        assert LoadCommand.LC_UUID == 0x1B


class TestVMProt:
    """Test VMProt enum values."""
    
    def test_vm_prot_none(self):
        """Test VM_PROT_NONE."""
        assert VMProt.VM_PROT_NONE == 0x00
        
    def test_vm_prot_read(self):
        """Test VM_PROT_READ."""
        assert VMProt.VM_PROT_READ == 0x01
        
    def test_vm_prot_write(self):
        """Test VM_PROT_WRITE."""
        assert VMProt.VM_PROT_WRITE == 0x02
        
    def test_vm_prot_execute(self):
        """Test VM_PROT_EXECUTE."""
        assert VMProt.VM_PROT_EXECUTE == 0x04
        
    def test_vm_prot_all(self):
        """Test combined protection flags."""
        rwx = VMProt.VM_PROT_READ | VMProt.VM_PROT_WRITE | VMProt.VM_PROT_EXECUTE
        assert rwx == 0x07


# ==================== Mach-O Data Structure Tests ====================

class TestIOSMemoryLayout:
    """Test iOS memory layout constants."""
    
    def test_ios_memory_layout_64bit(self):
        """Test iOS memory layout constants for 64-bit."""
        assert iOSMemoryLayout.TEXT_BASE_64 == 0x100000000
        assert iOSMemoryLayout.DYLD_BASE_64 == 0x7FFF00000000
        assert iOSMemoryLayout.STACK_TOP_64 == 0x7FFFFFFF0000
        assert iOSMemoryLayout.HEAP_BASE_64 == 0x120000000
        assert iOSMemoryLayout.DYLIB_BASE_64 == 0x180000000
    
    def test_ios_memory_layout_32bit(self):
        """Test iOS memory layout constants for 32-bit."""
        assert iOSMemoryLayout.TEXT_BASE_32 == 0x4000
        assert iOSMemoryLayout.DYLD_BASE_32 == 0x1FE00000
        assert iOSMemoryLayout.STACK_TOP_32 == 0xC0000000
        assert iOSMemoryLayout.HEAP_BASE_32 == 0x02000000
        assert iOSMemoryLayout.DYLIB_BASE_32 == 0x30000000


class TestMachOHeader:
    """Test MachOHeader dataclass."""
    
    def test_macho_header_creation(self):
        """Test creating Mach-O header."""
        header = MachOHeader(
            magic=0xFEEDFACF,  # MH_MAGIC_64
            cputype=0x0100000C,  # ARM64
            cpusubtype=0,
            filetype=2,  # MH_EXECUTE
            ncmds=10,
            sizeofcmds=1000,
            flags=0x00200085,
            reserved=0
        )
        
        assert header.magic == 0xFEEDFACF
        assert header.filetype == 2
        assert header.ncmds == 10
    
    def test_macho_header_32bit(self):
        """Test 32-bit Mach-O header."""
        header = MachOHeader(
            magic=0xFEEDFACE,  # MH_MAGIC
            cputype=12,  # ARM
            cpusubtype=9,
            filetype=2,
            ncmds=5,
            sizeofcmds=500,
            flags=0,
            reserved=0
        )
        
        assert header.magic == 0xFEEDFACE


class TestMachOSegment:
    """Test MachOSegment dataclass."""
    
    def test_macho_segment_creation(self):
        """Test creating Mach-O segment."""
        segment = MachOSegment(
            cmd=0x19,  # LC_SEGMENT_64
            cmdsize=72,
            segname="__TEXT",
            vmaddr=0x100000000,
            vmsize=0x10000,
            fileoff=0,
            filesize=0x10000,
            maxprot=7,  # rwx
            initprot=5,  # r-x
            nsects=2,
            flags=0
        )
        
        assert segment.segname == "__TEXT"
        assert segment.vmaddr == 0x100000000
        assert segment.vmsize == 0x10000
        assert segment.initprot == 5
    
    def test_macho_segment_data(self):
        """Test __DATA segment."""
        segment = MachOSegment(
            cmd=0x19,  # LC_SEGMENT_64
            cmdsize=72,
            segname="__DATA",
            vmaddr=0x100010000,
            vmsize=0x4000,
            fileoff=0x10000,
            filesize=0x3000,
            maxprot=7,
            initprot=3,  # rw-
            nsects=4,
            flags=0
        )
        
        assert segment.segname == "__DATA"
        assert segment.initprot == 3


class TestMachOSection:
    """Test MachOSection dataclass."""
    
    def test_macho_section_creation(self):
        """Test creating Mach-O section."""
        section = MachOSection(
            sectname="__text",
            segname="__TEXT",
            addr=0x100001000,
            size=0x1000,
            offset=0x1000,
            align=4,
            reloff=0,
            nreloc=0,
            flags=0x80000400,  # S_ATTR_PURE_INSTRUCTIONS
            reserved1=0,
            reserved2=0,
            reserved3=0
        )
        
        assert section.sectname == "__text"
        assert section.segname == "__TEXT"
        assert section.addr == 0x100001000
    
    def test_macho_section_data(self):
        """Test __DATA section."""
        section = MachOSection(
            sectname="__data",
            segname="__DATA",
            addr=0x100010000,
            size=0x100,
            offset=0x10000,
            align=3,
            reloff=0,
            nreloc=0,
            flags=0,
            reserved1=0,
            reserved2=0,
            reserved3=0
        )
        
        assert section.sectname == "__data"
        assert section.segname == "__DATA"


class TestMachOSymbol:
    """Test MachOSymbol dataclass."""
    
    def test_macho_symbol_creation(self):
        """Test creating Mach-O symbol."""
        symbol = MachOSymbol(
            name="_main",
            n_type=0x0F,  # N_SECT | N_EXT
            n_sect=1,
            n_desc=0,
            n_value=0x100001000
        )
        
        assert symbol.name == "_main"
        assert symbol.n_value == 0x100001000


class TestLoadedImage:
    """Test LoadedImage dataclass."""
    
    def test_loaded_image_creation(self):
        """Test creating LoadedImage."""
        image = LoadedImage(
            path="/usr/lib/libc.dylib",
            macho=None,
            base_address=0x180000000,
            slide=0x1000000,
            segments={"__TEXT": (0x180000000, 0x10000)},
            symbols={"_malloc": 0x180001000}
        )
        
        assert image.path == "/usr/lib/libc.dylib"
        assert image.base_address == 0x180000000
        assert image.slide == 0x1000000
    
    def test_loaded_image_symbols(self):
        """Test LoadedImage symbol access."""
        image = LoadedImage(
            path="/test.dylib",
            macho=None,
            base_address=0x100000000,
            slide=0,
            segments={},
            symbols={
                "_func1": 0x100001000,
                "_func2": 0x100002000
            }
        )
        
        assert image.symbols["_func1"] == 0x100001000
        assert "_malloc" not in image.symbols
    
    def test_loaded_image_segments(self):
        """Test LoadedImage segment access."""
        image = LoadedImage(
            path="/test.dylib",
            macho=None,
            base_address=0x100000000,
            slide=0,
            segments={
                "__TEXT": (0x100000000, 0x10000),
                "__DATA": (0x100010000, 0x5000)
            },
            symbols={}
        )
        
        assert "__TEXT" in image.segments
        assert image.segments["__DATA"] == (0x100010000, 0x5000)


# ==================== Mach-O File Tests ====================

class TestMachOFile:
    """Test MachOFile dataclass."""
    
    def test_macho_file_creation(self):
        """Test creating MachOFile."""
        header = MachOHeader(
            magic=0xFEEDFACF,
            cputype=0x0100000C,
            cpusubtype=0,
            filetype=2,
            ncmds=0,
            sizeofcmds=0,
            flags=0,
            reserved=0
        )
        macho = MachOFile(header=header)
        
        assert macho.header == header
        assert isinstance(macho.segments, (list, dict))
        assert isinstance(macho.symbols, list)
        assert isinstance(macho.dylibs, list)
    
    def test_macho_file_with_segments(self):
        """Test MachOFile with segments."""
        header = MachOHeader(
            magic=0xFEEDFACF,
            cputype=0x0100000C,
            cpusubtype=0,
            filetype=2,
            ncmds=2,
            sizeofcmds=200,
            flags=0,
            reserved=0
        )
        macho = MachOFile(header=header)
        
        text_seg = MachOSegment(
            cmd=0x19,
            cmdsize=72,
            segname="__TEXT",
            vmaddr=0x100000000,
            vmsize=0x10000,
            fileoff=0,
            filesize=0x10000,
            maxprot=7,
            initprot=5,
            nsects=0,
            flags=0
        )
        
        if isinstance(macho.segments, dict):
            macho.segments["__TEXT"] = text_seg
        else:
            macho.segments.append(text_seg)
        
        assert len(macho.segments) >= 1


class TestDylibInfo:
    """Test DylibInfo dataclass."""
    
    def test_dylib_info_creation(self):
        """Test creating DylibInfo."""
        dylib = DylibInfo(
            name="/usr/lib/libSystem.B.dylib",
            timestamp=2,
            current_version=0x010F0000,
            compatibility_version=0x01000000
        )
        
        assert dylib.name == "/usr/lib/libSystem.B.dylib"
        assert dylib.timestamp == 2
        assert dylib.current_version == 0x010F0000
        
    def test_dylib_info_version_encoding(self):
        """Test dylib version encoding."""
        # Version 1.0.0 encoded
        version_1_0_0 = (1 << 16) | (0 << 8) | 0
        assert version_1_0_0 == 0x10000
        
        # Version 1.15.0 encoded
        version_1_15_0 = (1 << 16) | (15 << 8) | 0
        assert version_1_15_0 == 0x10F00


# ==================== Objective-C Type Encoding Tests ====================

class TestTypeEncoding:
    """Test TypeEncoding enum."""
    
    def test_type_encoding_char(self):
        """Test char type encoding."""
        assert TypeEncoding.CHAR == 'c'
        
    def test_type_encoding_int(self):
        """Test int type encoding."""
        assert TypeEncoding.INT == 'i'
        
    def test_type_encoding_long_long(self):
        """Test long long type encoding."""
        assert TypeEncoding.LONG_LONG == 'q'
        
    def test_type_encoding_object(self):
        """Test object type encoding."""
        assert TypeEncoding.OBJECT == '@'
        
    def test_type_encoding_class(self):
        """Test class type encoding."""
        assert TypeEncoding.CLASS == '#'
        
    def test_type_encoding_selector(self):
        """Test selector type encoding."""
        assert TypeEncoding.SELECTOR == ':'
        
    def test_type_encoding_pointer(self):
        """Test pointer type encoding."""
        assert TypeEncoding.POINTER == '^'
        
    def test_type_encoding_void(self):
        """Test void type encoding."""
        assert TypeEncoding.VOID == 'v'
        
    def test_type_encoding_bool(self):
        """Test bool type encoding."""
        assert TypeEncoding.BOOL == 'B'
        
    def test_type_encoding_float(self):
        """Test float type encoding."""
        assert TypeEncoding.FLOAT == 'f'
        
    def test_type_encoding_double(self):
        """Test double type encoding."""
        assert TypeEncoding.DOUBLE == 'd'


# ==================== Objective-C Structure Tests ====================

class TestObjCIvar:
    """Test ObjCIvar dataclass."""
    
    def test_ivar_creation(self):
        """Test creating ObjCIvar."""
        ivar = ObjCIvar(
            name="_value",
            type_encoding="@",
            offset=8,
            size=8
        )
        
        assert ivar.name == "_value"
        assert ivar.type_encoding == "@"
        assert ivar.offset == 8
        assert ivar.size == 8
        
    def test_ivar_primitive_type(self):
        """Test ivar with primitive type."""
        ivar = ObjCIvar(
            name="_count",
            type_encoding="q",
            offset=16,
            size=8
        )
        
        assert ivar.type_encoding == "q"  # long long


class TestObjCMethod:
    """Test ObjCMethod dataclass."""
    
    def test_method_creation(self):
        """Test creating ObjCMethod."""
        method = ObjCMethod(
            name="initWithValue:",
            type_encoding="@@:@",
            implementation=0x100001000
        )
        
        assert method.name == "initWithValue:"
        assert method.type_encoding == "@@:@"
        assert method.implementation == 0x100001000
        
    def test_method_with_python_impl(self):
        """Test method with Python implementation."""
        def my_impl(obj, *args):
            return 42
            
        method = ObjCMethod(
            name="testMethod",
            type_encoding="i@:",
            implementation=0,
            python_impl=my_impl
        )
        
        assert method.python_impl is not None
        assert method.python_impl(None) == 42
        
    def test_method_selector_parsing(self):
        """Test method selector with multiple parts."""
        method = ObjCMethod(
            name="setObject:forKey:",
            type_encoding="v@:@@",
            implementation=0
        )
        
        assert ":" in method.name
        assert method.name.count(":") == 2  # Two arguments


class TestObjCProperty:
    """Test ObjCProperty dataclass."""
    
    def test_property_creation(self):
        """Test creating ObjCProperty."""
        prop = ObjCProperty(
            name="title",
            attributes="T@\"NSString\",N,V_title",
            getter="title",
            setter="setTitle:"
        )
        
        assert prop.name == "title"
        assert "NSString" in prop.attributes
        assert prop.getter == "title"
        assert prop.setter == "setTitle:"
        
    def test_readonly_property(self):
        """Test readonly property."""
        prop = ObjCProperty(
            name="count",
            attributes="TQ,R,V_count",
            getter="count",
            setter=None
        )
        
        assert prop.setter is None
        assert "R" in prop.attributes  # Readonly


class TestObjCProtocol:
    """Test ObjCProtocol dataclass."""
    
    def test_protocol_creation(self):
        """Test creating ObjCProtocol."""
        proto = ObjCProtocol(
            name="NSCopying"
        )
        
        assert proto.name == "NSCopying"
        assert isinstance(proto.methods, dict)
        assert isinstance(proto.class_methods, dict)


class TestObjCClass:
    """Test ObjCClass dataclass."""
    
    def test_class_creation(self):
        """Test creating ObjCClass."""
        cls = ObjCClass(
            name="MyClass",
            superclass=None,
            address=0x100003000,
            instance_size=16
        )
        
        assert cls.name == "MyClass"
        assert cls.superclass is None
        assert cls.address == 0x100003000
        assert cls.instance_size == 16
        
    def test_class_with_superclass(self):
        """Test class with superclass."""
        nsobject = ObjCClass(
            name="NSObject",
            superclass=None,
            address=0x100001000,
            instance_size=8
        )
        
        myclass = ObjCClass(
            name="MyClass",
            superclass=nsobject,
            address=0x100002000,
            instance_size=16
        )
        
        assert myclass.superclass == nsobject
        assert myclass.superclass.name == "NSObject"
        
    def test_class_with_methods(self):
        """Test class with methods."""
        cls = ObjCClass(
            name="MyClass",
            superclass=None,
            address=0x100003000,
            instance_size=8
        )
        
        cls.methods["init"] = ObjCMethod("init", "@@:", 0)
        cls.methods["description"] = ObjCMethod("description", "@@:", 0)
        
        assert "init" in cls.methods
        assert "description" in cls.methods
        assert len(cls.methods) >= 2
        
    def test_class_responds_to(self):
        """Test class responds_to method."""
        cls = ObjCClass(
            name="MyClass",
            superclass=None,
            address=0x100003000,
            instance_size=8
        )
        cls.methods["testMethod"] = ObjCMethod("testMethod", "v@:", 0)
        
        assert cls.responds_to("testMethod") == True
        assert cls.responds_to("unknownMethod") == False


class TestObjCObject:
    """Test ObjCObject dataclass."""
    
    def test_object_creation(self):
        """Test creating ObjCObject."""
        cls = ObjCClass(
            name="MyClass",
            superclass=None,
            address=0x100001000,
            instance_size=8
        )
        
        obj = ObjCObject(
            isa=cls,
            address=0x200001000,
            retain_count=1
        )
        
        assert obj.isa == cls
        assert obj.address == 0x200001000
        assert obj.retain_count == 1
        
    def test_object_ivars(self):
        """Test object ivar access."""
        cls = ObjCClass(
            name="MyClass",
            superclass=None,
            address=0x100001000,
            instance_size=16
        )
        
        obj = ObjCObject(
            isa=cls,
            address=0x200001000,
            retain_count=1
        )
        
        obj.set_ivar("_value", 42)
        assert obj.get_ivar("_value") == 42
        
    def test_object_retain_release(self):
        """Test object retain/release."""
        cls = ObjCClass(
            name="MyClass",
            superclass=None,
            address=0x100001000,
            instance_size=8
        )
        
        obj = ObjCObject(
            isa=cls,
            address=0x200001000,
            retain_count=1
        )
        
        obj.retain_count += 1  # retain
        assert obj.retain_count == 2
        
        obj.retain_count -= 1  # release
        assert obj.retain_count == 1


class TestObjCSelector:
    """Test ObjCSelector dataclass."""
    
    def test_selector_creation(self):
        """Test creating ObjCSelector."""
        sel = ObjCSelector(
            name="initWithFrame:",
            address=0x100004000
        )
        
        assert sel.name == "initWithFrame:"
        assert sel.address == 0x100004000
        
    def test_selector_argument_count(self):
        """Test selector argument counting."""
        sel = ObjCSelector(
            name="setObject:forKey:animated:",
            address=0x100004000
        )
        
        # Count colons for argument count
        arg_count = sel.name.count(":")
        assert arg_count == 3


class TestObjCBlock:
    """Test ObjCBlock dataclass."""
    
    def test_block_creation(self):
        """Test creating ObjCBlock."""
        block = ObjCBlock(
            isa=0x100001000,
            flags=0x50000000,
            reserved=0,
            invoke=0x100002000,
            descriptor=0x100003000
        )
        
        assert block.isa == 0x100001000
        assert block.flags == 0x50000000
        assert block.invoke == 0x100002000


# ==================== Objective-C Runtime Tests ====================

class TestObjCRuntime:
    """Test ObjCRuntime class."""
    
    @pytest.fixture
    def runtime(self):
        """Create runtime with mock emulator."""
        emu = MockEmulator()
        return ObjCRuntime(emu)
        
    def test_runtime_initialization(self, runtime):
        """Test runtime initialization."""
        assert runtime is not None
        assert hasattr(runtime, 'classes')
        assert hasattr(runtime, 'selectors')
        
    def test_runtime_root_classes(self, runtime):
        """Test root classes are registered."""
        assert "NSObject" in runtime.classes
        
    def test_runtime_register_class(self, runtime):
        """Test registering a new class."""
        cls = runtime.register_class("TestClass")
        
        assert cls is not None
        assert cls.name == "TestClass"
        assert "TestClass" in runtime.classes
        
    def test_runtime_register_class_with_superclass(self, runtime):
        """Test registering class with superclass."""
        nsobject = runtime.get_class("NSObject")
        cls = runtime.register_class("MySubclass", nsobject)
        
        assert cls.superclass == nsobject
        
    def test_runtime_get_class(self, runtime):
        """Test getting class by name."""
        runtime.register_class("TestClass")
        
        cls = runtime.get_class("TestClass")
        assert cls is not None
        assert cls.name == "TestClass"
        
        nonexistent = runtime.get_class("NonExistent")
        assert nonexistent is None
        
    def test_runtime_get_selector(self, runtime):
        """Test getting/creating selector."""
        sel = runtime.get_selector("testMethod:")
        
        assert sel is not None
        assert sel.name == "testMethod:"
        assert sel.address > 0
        
    def test_runtime_selector_caching(self, runtime):
        """Test selector caching."""
        sel1 = runtime.get_selector("cachedMethod:")
        sel2 = runtime.get_selector("cachedMethod:")
        
        assert sel1 is sel2
        assert sel1.address == sel2.address
        
    def test_runtime_alloc_object(self, runtime):
        """Test allocating object."""
        cls = runtime.get_class("NSObject")
        obj = runtime.alloc_object(cls)
        
        assert obj is not None
        assert obj.isa == cls
        assert obj.retain_count == 1
        assert obj.address > 0
        
    def test_runtime_get_object(self, runtime):
        """Test getting object by address."""
        cls = runtime.get_class("NSObject")
        obj = runtime.alloc_object(cls)
        
        retrieved = runtime.get_object(obj.address)
        assert retrieved == obj
        
        nonexistent = runtime.get_object(0xDEADBEEF)
        assert nonexistent is None
        
    def test_runtime_release_object(self, runtime):
        """Test releasing object."""
        cls = runtime.get_class("NSObject")
        obj = runtime.alloc_object(cls)
        
        # Retain
        obj.retain_count += 1
        assert obj.retain_count == 2
        
        # Release
        runtime.release_object(obj)
        assert obj.retain_count == 1
        
        # Final release
        runtime.release_object(obj)
        assert obj.retain_count == 0
        
    def test_runtime_foundation_classes(self, runtime):
        """Test Foundation classes are registered."""
        foundation_classes = ["NSString", "NSArray", "NSDictionary", "NSNumber", "NSData"]
        
        for class_name in foundation_classes:
            cls = runtime.get_class(class_name)
            assert cls is not None, f"{class_name} not found"
            
    def test_runtime_msg_send_instance_method(self, runtime):
        """Test objc_msgSend with instance method."""
        cls = runtime.get_class("NSObject")
        obj = runtime.alloc_object(cls)
        
        # Call retain
        result = runtime.msg_send(obj.address, "retain")
        
        # Result should be the object's address
        assert result == obj.address
        
    def test_runtime_msg_send_class_method(self, runtime):
        """Test objc_msgSend with class method."""
        cls = runtime.get_class("NSObject")
        
        # Call alloc - class method
        result = runtime.msg_send(cls.address, "alloc")
        
        # Should return new object address
        assert result > 0


# ==================== Darwin Syscall Tests ====================

class TestBSDSyscall:
    """Test BSDSyscall enum."""
    
    def test_sys_exit(self):
        """Test SYS_exit number."""
        assert BSDSyscall.SYS_exit == 1
        
    def test_sys_fork(self):
        """Test SYS_fork number."""
        assert BSDSyscall.SYS_fork == 2
        
    def test_sys_read(self):
        """Test SYS_read number."""
        assert BSDSyscall.SYS_read == 3
        
    def test_sys_write(self):
        """Test SYS_write number."""
        assert BSDSyscall.SYS_write == 4
        
    def test_sys_open(self):
        """Test SYS_open number."""
        assert BSDSyscall.SYS_open == 5
        
    def test_sys_close(self):
        """Test SYS_close number."""
        assert BSDSyscall.SYS_close == 6
        
    def test_sys_mmap(self):
        """Test SYS_mmap number."""
        assert BSDSyscall.SYS_mmap == 197
        
    def test_sys_munmap(self):
        """Test SYS_munmap number."""
        assert BSDSyscall.SYS_munmap == 73
        
    def test_sys_getpid(self):
        """Test SYS_getpid number."""
        assert BSDSyscall.SYS_getpid == 20
        
    def test_sys_getuid(self):
        """Test SYS_getuid number."""
        assert BSDSyscall.SYS_getuid == 24


class TestMachTrap:
    """Test MachTrap enum."""
    
    def test_mach_msg_trap(self):
        """Test MACH_MSG_TRAP number."""
        assert MachTrap.MACH_MSG_TRAP == -31
        
    def test_task_self_trap(self):
        """Test TASK_SELF_TRAP number."""
        assert MachTrap.TASK_SELF_TRAP == -28
        
    def test_thread_self_trap(self):
        """Test THREAD_SELF_TRAP number."""
        assert MachTrap.THREAD_SELF_TRAP == -27
        
    def test_host_self_trap(self):
        """Test HOST_SELF_TRAP number."""
        assert MachTrap.HOST_SELF_TRAP == -29
        
    def test_semaphore_signal_trap(self):
        """Test SEMAPHORE_SIGNAL_TRAP number."""
        assert MachTrap.SEMAPHORE_SIGNAL_TRAP == -33
        
    def test_semaphore_wait_trap(self):
        """Test SEMAPHORE_WAIT_TRAP number."""
        assert MachTrap.SEMAPHORE_WAIT_TRAP == -36


class TestErrno:
    """Test Errno enum."""
    
    def test_eperm(self):
        """Test EPERM value."""
        assert Errno.EPERM == 1
        
    def test_enoent(self):
        """Test ENOENT value."""
        assert Errno.ENOENT == 2
        
    def test_ebadf(self):
        """Test EBADF value."""
        assert Errno.EBADF == 9
        
    def test_enomem(self):
        """Test ENOMEM value."""
        assert Errno.ENOMEM == 12
        
    def test_eacces(self):
        """Test EACCES value."""
        assert Errno.EACCES == 13
        
    def test_einval(self):
        """Test EINVAL value."""
        assert Errno.EINVAL == 22
        
    def test_enosys(self):
        """Test ENOSYS value."""
        assert Errno.ENOSYS == 78
        
    def test_eagain_ewouldblock(self):
        """Test EAGAIN equals EWOULDBLOCK."""
        assert Errno.EAGAIN == Errno.EWOULDBLOCK == 35


class TestDarwinSyscallState:
    """Test DarwinSyscallState dataclass."""
    
    def test_state_creation(self):
        """Test creating syscall state."""
        state = DarwinSyscallState()
        
        assert state.pid == 1234
        assert state.uid == 501
        assert state.gid == 501
        
    def test_state_file_descriptors(self):
        """Test file descriptor tracking."""
        state = DarwinSyscallState()
        
        assert state.next_fd == 3  # 0,1,2 are stdin/stdout/stderr
        assert len(state.open_files) == 0
        
    def test_state_mach_ports(self):
        """Test Mach port values."""
        state = DarwinSyscallState()
        
        assert state.task_port == 0x103
        assert state.thread_port == 0x203
        assert state.host_port == 0x303


class TestDarwinSyscallHandler:
    """Test DarwinSyscallHandler class."""
    
    @pytest.fixture
    def handler(self):
        """Create syscall handler with mock emulator."""
        emu = MockEmulator()
        return DarwinSyscallHandler(emu)
        
    def test_handler_initialization(self, handler):
        """Test handler initialization."""
        assert handler is not None
        assert handler.state is not None
        assert len(handler._handlers) > 0
        assert len(handler._mach_handlers) > 0
        
    def test_handler_virtual_files(self, handler):
        """Test virtual filesystem setup."""
        assert '/dev/null' in handler.state.virtual_files
        assert '/dev/urandom' in handler.state.virtual_files
        assert '/dev/random' in handler.state.virtual_files
        
    def test_handler_getpid(self, handler):
        """Test getpid syscall."""
        result = handler.handle(BSDSyscall.SYS_getpid)
        assert result == handler.state.pid
        
    def test_handler_getuid(self, handler):
        """Test getuid syscall."""
        result = handler.handle(BSDSyscall.SYS_getuid)
        assert result == handler.state.uid
        
    def test_handler_getgid(self, handler):
        """Test getgid syscall."""
        result = handler.handle(BSDSyscall.SYS_getgid)
        assert result == handler.state.gid
        
    def test_handler_geteuid(self, handler):
        """Test geteuid syscall."""
        result = handler.handle(BSDSyscall.SYS_geteuid)
        assert result == handler.state.euid
        
    def test_handler_getegid(self, handler):
        """Test getegid syscall."""
        result = handler.handle(BSDSyscall.SYS_getegid)
        assert result == handler.state.egid
        
    def test_handler_close_invalid_fd(self, handler):
        """Test close with invalid fd."""
        result = handler.handle(BSDSyscall.SYS_close, 999)
        assert result == -Errno.EBADF
        
    def test_handler_read_invalid_fd(self, handler):
        """Test read with invalid fd."""
        result = handler.handle(BSDSyscall.SYS_read, 999, 0x1000, 100)
        assert result == -Errno.EBADF
        
    def test_handler_mach_task_self(self, handler):
        """Test task_self Mach trap."""
        result = handler.handle(MachTrap.TASK_SELF_TRAP)
        assert result == handler.state.task_port
        
    def test_handler_mach_thread_self(self, handler):
        """Test thread_self Mach trap."""
        result = handler.handle(MachTrap.THREAD_SELF_TRAP)
        assert result == handler.state.thread_port
        
    def test_handler_mach_host_self(self, handler):
        """Test host_self Mach trap."""
        result = handler.handle(MachTrap.HOST_SELF_TRAP)
        assert result == handler.state.host_port
        
    def test_handler_unhandled_syscall(self, handler):
        """Test unhandled syscall returns ENOSYS."""
        # Use a syscall number that likely isn't handled
        result = handler.handle(9999)
        assert result == -Errno.ENOSYS
        
    def test_handler_register_hook(self, handler):
        """Test registering syscall hook."""
        hook_called = [False]
        
        def my_hook(emu, *args):
            hook_called[0] = True
            return 42
        
        handler.register_hook("getpid", my_hook)
        result = handler.handle(BSDSyscall.SYS_getpid)
        
        assert hook_called[0]
        assert result == 42


# ==================== iOS Emulator Tests ====================

class TestDyldEmulator:
    """Test DyldEmulator class."""
    
    @pytest.fixture
    def dyld(self):
        """Create DyldEmulator with mock iOS emulator."""
        emu = MockEmulator()
        ios = Mock()
        ios.emulator = emu
        dyld = DyldEmulator(ios)
        dyld.emu = emu
        return dyld
        
    def test_dyld_initialization(self, dyld):
        """Test DyldEmulator initialization."""
        assert dyld is not None
        assert hasattr(dyld, 'images')
        assert hasattr(dyld, 'symbol_cache')
        
    def test_dyld_symbol_cache(self, dyld):
        """Test symbol caching."""
        dyld.symbol_cache["_malloc"] = 0x100001000
        
        assert "_malloc" in dyld.symbol_cache
        assert dyld.symbol_cache["_malloc"] == 0x100001000


class TestiOSEmulator:
    """Test iOSEmulator class."""
    
    @pytest.fixture
    def ios_emu(self):
        """Create iOSEmulator with mock emulator."""
        emu = MockEmulator()
        return iOSEmulator(emu)
        
    def test_ios_emulator_initialization(self, ios_emu):
        """Test iOSEmulator initialization."""
        assert ios_emu is not None
        assert ios_emu.syscall is not None
        assert ios_emu.objc is not None
        assert ios_emu.dyld is not None
        
    def test_ios_emulator_bundle_info(self, ios_emu):
        """Test iOS bundle info defaults."""
        assert ios_emu.bundle_id == "com.example.app"
        assert "Application" in ios_emu.app_path
        
    def test_ios_emulator_hooks(self, ios_emu):
        """Test function hooks exist."""
        assert "_printf" in ios_emu.hooks or hasattr(ios_emu, 'hooks')
        
    def test_ios_emulator_library_stubs(self, ios_emu):
        """Test library stubs are set up."""
        expected_stubs = [
            "_malloc", "_free", "_memcpy", "_strlen",
            "_objc_msgSend", "_objc_getClass"
        ]
        
        for stub in expected_stubs:
            assert stub in ios_emu.hooks, f"Missing stub: {stub}"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
