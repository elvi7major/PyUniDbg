"""
Tests for ELF Loader.

P1 Priority - ELF loading must work correctly for library emulation.
"""

import pytest
from unittest.mock import Mock, MagicMock, patch
from pathlib import Path


class TestSymbol:
    """Test Symbol dataclass."""
    
    def test_create_symbol(self):
        """Should create symbol."""
        from pyunidbg.loader.elf_loader import Symbol
        sym = Symbol(
            name="test_func",
            address=0x1000,
            size=100,
            type="FUNC",
            binding="GLOBAL"
        )
        assert sym.name == "test_func"
        assert sym.address == 0x1000
    
    def test_symbol_is_function(self):
        """Should detect function symbols."""
        from pyunidbg.loader.elf_loader import Symbol
        sym = Symbol(name="func", address=0x1000, size=100, type="FUNC", binding="GLOBAL")
        assert sym.is_function
    
    def test_symbol_not_function(self):
        """Should detect non-function symbols."""
        from pyunidbg.loader.elf_loader import Symbol
        sym = Symbol(name="data", address=0x2000, size=4, type="OBJECT", binding="GLOBAL")
        assert not sym.is_function
    
    def test_symbol_is_exported(self):
        """Should detect exported symbols."""
        from pyunidbg.loader.elf_loader import Symbol
        sym = Symbol(name="func", address=0x1000, size=100, type="FUNC", binding="GLOBAL")
        assert sym.is_exported
    
    def test_symbol_weak_is_exported(self):
        """Should treat weak symbols as exported."""
        from pyunidbg.loader.elf_loader import Symbol
        sym = Symbol(name="func", address=0x1000, size=100, type="FUNC", binding="WEAK")
        assert sym.is_exported
    
    def test_symbol_local_not_exported(self):
        """Should detect local symbols as not exported."""
        from pyunidbg.loader.elf_loader import Symbol
        sym = Symbol(name="local_func", address=0x1000, size=100, type="FUNC", binding="LOCAL")
        assert not sym.is_exported
    
    def test_symbol_with_section(self):
        """Should store section info."""
        from pyunidbg.loader.elf_loader import Symbol
        sym = Symbol(name="func", address=0x1000, size=100, type="FUNC", 
                     binding="GLOBAL", section=".text")
        assert sym.section == ".text"


class TestRelocation:
    """Test Relocation dataclass."""
    
    def test_create_relocation(self):
        """Should create relocation."""
        from pyunidbg.loader.elf_loader import Relocation
        rel = Relocation(offset=0x1000, type=1, symbol="printf")
        assert rel.offset == 0x1000
        assert rel.type == 1
        assert rel.symbol == "printf"
    
    def test_relocation_with_addend(self):
        """Should store addend."""
        from pyunidbg.loader.elf_loader import Relocation
        rel = Relocation(offset=0x1000, type=1, symbol="printf", addend=8)
        assert rel.addend == 8
    
    def test_relocation_no_symbol(self):
        """Should allow null symbol."""
        from pyunidbg.loader.elf_loader import Relocation
        rel = Relocation(offset=0x1000, type=1027, symbol=None)  # R_AARCH64_RELATIVE
        assert rel.symbol is None


class TestLoadedModule:
    """Test LoadedModule dataclass."""
    
    def test_create_module(self):
        """Should create loaded module."""
        from pyunidbg.loader.elf_loader import LoadedModule
        mod = LoadedModule(
            name="libnative",
            path=Path("/test/libnative.so"),
            base_address=0x70000000,
            size=0x10000
        )
        assert mod.name == "libnative"
        assert mod.base_address == 0x70000000
    
    def test_module_get_symbol(self):
        """Should get symbol by name."""
        from pyunidbg.loader.elf_loader import LoadedModule, Symbol
        mod = LoadedModule(
            name="lib",
            path=Path("/lib.so"),
            base_address=0x1000,
            size=0x1000
        )
        sym = Symbol(name="func", address=0x1100, size=10, type="FUNC", binding="GLOBAL")
        mod.symbols["func"] = sym
        
        result = mod.get_symbol("func")
        assert result == sym
    
    def test_module_get_symbol_not_found(self):
        """Should return None for missing symbol."""
        from pyunidbg.loader.elf_loader import LoadedModule
        mod = LoadedModule(name="lib", path=Path("/lib.so"), base_address=0x1000, size=0x1000)
        assert mod.get_symbol("nonexistent") is None
    
    def test_module_get_symbol_at(self):
        """Should get symbol at address."""
        from pyunidbg.loader.elf_loader import LoadedModule, Symbol
        mod = LoadedModule(name="lib", path=Path("/lib.so"), base_address=0x1000, size=0x1000)
        sym = Symbol(name="func", address=0x1100, size=10, type="FUNC", binding="GLOBAL")
        mod.symbols_by_addr[0x1100] = sym
        
        result = mod.get_symbol_at(0x1100)
        assert result == sym
    
    def test_module_get_function_address(self):
        """Should get function address."""
        from pyunidbg.loader.elf_loader import LoadedModule, Symbol
        mod = LoadedModule(name="lib", path=Path("/lib.so"), base_address=0x1000, size=0x1000)
        sym = Symbol(name="func", address=0x1100, size=10, type="FUNC", binding="GLOBAL")
        mod.symbols["func"] = sym
        
        addr = mod.get_function_address("func")
        assert addr == 0x1100
    
    def test_module_get_function_address_not_func(self):
        """Should return None for non-function."""
        from pyunidbg.loader.elf_loader import LoadedModule, Symbol
        mod = LoadedModule(name="lib", path=Path("/lib.so"), base_address=0x1000, size=0x1000)
        sym = Symbol(name="data", address=0x1100, size=10, type="OBJECT", binding="GLOBAL")
        mod.symbols["data"] = sym
        
        addr = mod.get_function_address("data")
        assert addr is None
    
    def test_module_init_arrays(self):
        """Should store init arrays."""
        from pyunidbg.loader.elf_loader import LoadedModule
        mod = LoadedModule(name="lib", path=Path("/lib.so"), base_address=0x1000, size=0x1000)
        mod.init_array = [0x1100, 0x1200]
        assert len(mod.init_array) == 2
    
    def test_module_jni_onload(self):
        """Should store JNI_OnLoad address."""
        from pyunidbg.loader.elf_loader import LoadedModule
        mod = LoadedModule(name="lib", path=Path("/lib.so"), base_address=0x1000, size=0x1000)
        mod.jni_onload = 0x1500
        assert mod.jni_onload == 0x1500
    
    def test_module_repr(self):
        """Should have string representation."""
        from pyunidbg.loader.elf_loader import LoadedModule
        mod = LoadedModule(name="lib", path=Path("/lib.so"), base_address=0x1000, size=0x1000)
        s = repr(mod)
        assert "lib" in s
        assert "0x1000" in s


class TestELFLoader:
    """Test ELFLoader class."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu.arch = "arm64"
        emu.memory = Mock()
        emu.memory.allocate_lib_space = Mock(return_value=0x70000000)
        emu.memory.map = Mock()
        emu.memory.write = Mock()
        return emu
    
    def test_create_loader(self, mock_emulator):
        """Should create ELF loader."""
        from pyunidbg.loader.elf_loader import ELFLoader
        loader = ELFLoader(mock_emulator)
        assert loader is not None
    
    def test_loader_empty_modules(self, mock_emulator):
        """Should start with no modules."""
        from pyunidbg.loader.elf_loader import ELFLoader
        loader = ELFLoader(mock_emulator)
        assert len(loader._modules) == 0
    
    def test_loader_empty_global_symbols(self, mock_emulator):
        """Should start with no global symbols."""
        from pyunidbg.loader.elf_loader import ELFLoader
        loader = ELFLoader(mock_emulator)
        assert len(loader._global_symbols) == 0
    
    def test_load_nonexistent_file(self, mock_emulator):
        """Should raise for nonexistent file."""
        from pyunidbg.loader.elf_loader import ELFLoader
        loader = ELFLoader(mock_emulator)
        
        with pytest.raises(FileNotFoundError):
            loader.load("/nonexistent/file.so")


class TestELFLoaderArchCheck:
    """Test ELF loader architecture checking."""
    
    @pytest.fixture
    def loader(self):
        """Create ELF loader with mock emulator."""
        emu = Mock()
        emu.arch = "arm64"
        emu.memory = Mock()
        
        from pyunidbg.loader.elf_loader import ELFLoader
        return ELFLoader(emu)
    
    def test_check_architecture_method_exists(self, loader):
        """Should have architecture check method."""
        assert hasattr(loader, '_check_architecture')
    
    def test_calculate_load_size_method_exists(self, loader):
        """Should have load size calculation method."""
        assert hasattr(loader, '_calculate_load_size')


# =============================================================================
# Additional comprehensive tests for ELF loader methods
# =============================================================================

class TestELFLoaderCheckArchitecture:
    """Test _check_architecture method."""
    
    @pytest.fixture
    def loader_arm64(self):
        """Create ARM64 emulator loader."""
        from pyunidbg.loader.elf_loader import ELFLoader
        from pyunidbg.core.constants import Architecture
        
        emu = Mock()
        emu.arch = Architecture.ARM64
        emu.memory = Mock()
        return ELFLoader(emu)
    
    @pytest.fixture
    def loader_arm(self):
        """Create ARM32 emulator loader."""
        from pyunidbg.loader.elf_loader import ELFLoader
        from pyunidbg.core.constants import Architecture
        
        emu = Mock()
        emu.arch = Architecture.ARM
        emu.memory = Mock()
        return ELFLoader(emu)
    
    def test_arm64_elf_on_arm64_emulator(self, loader_arm64):
        """Should accept ARM64 ELF on ARM64 emulator."""
        import lief
        binary = Mock()
        binary.header = Mock()
        binary.header.machine_type = lief.ELF.ARCH.AARCH64
        
        # Should not raise
        loader_arm64._check_architecture(binary)
    
    def test_arm_elf_on_arm_emulator(self, loader_arm):
        """Should accept ARM ELF on ARM emulator."""
        import lief
        binary = Mock()
        binary.header = Mock()
        binary.header.machine_type = lief.ELF.ARCH.ARM
        
        # Should not raise
        loader_arm._check_architecture(binary)
    
    def test_arm_elf_on_arm64_emulator_raises(self, loader_arm64):
        """Should reject ARM ELF on ARM64 emulator."""
        import lief
        binary = Mock()
        binary.header = Mock()
        binary.header.machine_type = lief.ELF.ARCH.ARM
        
        with pytest.raises(ValueError) as exc_info:
            loader_arm64._check_architecture(binary)
        
        assert "mismatch" in str(exc_info.value).lower()
    
    def test_arm64_elf_on_arm_emulator_raises(self, loader_arm):
        """Should reject ARM64 ELF on ARM emulator."""
        import lief
        binary = Mock()
        binary.header = Mock()
        binary.header.machine_type = lief.ELF.ARCH.AARCH64
        
        with pytest.raises(ValueError) as exc_info:
            loader_arm._check_architecture(binary)
        
        assert "mismatch" in str(exc_info.value).lower()


class TestELFLoaderCalculateLoadSize:
    """Test _calculate_load_size method."""
    
    @pytest.fixture
    def loader(self):
        """Create ELF loader."""
        from pyunidbg.loader.elf_loader import ELFLoader
        
        emu = Mock()
        emu.arch = "arm64"
        emu.memory = Mock()
        return ELFLoader(emu)
    
    def test_single_load_segment(self, loader):
        """Should calculate size for single segment."""
        import lief
        
        segment = Mock()
        segment.type = lief.ELF.Segment.TYPE.LOAD
        segment.virtual_address = 0
        segment.virtual_size = 0x1000
        
        binary = Mock()
        binary.segments = [segment]
        
        size = loader._calculate_load_size(binary)
        assert size > 0
    
    def test_multiple_load_segments(self, loader):
        """Should calculate size spanning multiple segments."""
        import lief
        
        seg1 = Mock()
        seg1.type = lief.ELF.Segment.TYPE.LOAD
        seg1.virtual_address = 0
        seg1.virtual_size = 0x1000
        
        seg2 = Mock()
        seg2.type = lief.ELF.Segment.TYPE.LOAD
        seg2.virtual_address = 0x2000
        seg2.virtual_size = 0x500
        
        binary = Mock()
        binary.segments = [seg1, seg2]
        
        size = loader._calculate_load_size(binary)
        # Should span from 0 to 0x2500, aligned
        assert size >= 0x2500
    
    def test_ignores_non_load_segments(self, loader):
        """Should ignore non-LOAD segments."""
        import lief
        
        load_seg = Mock()
        load_seg.type = lief.ELF.Segment.TYPE.LOAD
        load_seg.virtual_address = 0
        load_seg.virtual_size = 0x1000
        
        dynamic_seg = Mock()
        dynamic_seg.type = lief.ELF.Segment.TYPE.DYNAMIC
        
        binary = Mock()
        binary.segments = [load_seg, dynamic_seg]
        
        size = loader._calculate_load_size(binary)
        # Size should only account for LOAD segment
        assert size >= 0x1000
    
    def test_no_load_segments(self, loader):
        """Should return 0 for no LOAD segments."""
        import lief
        
        binary = Mock()
        binary.segments = []
        
        size = loader._calculate_load_size(binary)
        assert size == 0


class TestELFLoaderResolveSymbol:
    """Test _resolve_symbol method."""
    
    @pytest.fixture
    def loader(self):
        """Create ELF loader with some symbols."""
        from pyunidbg.loader.elf_loader import ELFLoader, LoadedModule, Symbol
        
        emu = Mock()
        emu.arch = "arm64"
        emu.memory = Mock()
        loader = ELFLoader(emu)
        
        # Add a global symbol
        mod = LoadedModule(
            name="libc",
            path=Path("/system/lib64/libc.so"),
            base_address=0x7000000000,
            size=0x100000
        )
        sym = Symbol(name="printf", address=0x7000001000, size=100, 
                    type="FUNC", binding="GLOBAL")
        mod.symbols["printf"] = sym
        loader._global_symbols["printf"] = (mod, sym)
        
        return loader
    
    def test_resolve_from_current_module(self, loader):
        """Should resolve symbol from current module first."""
        from pyunidbg.loader.elf_loader import LoadedModule, Symbol
        
        current_mod = LoadedModule(
            name="mylib",
            path=Path("/mylib.so"),
            base_address=0x8000000000,
            size=0x1000
        )
        local_sym = Symbol(name="local_func", address=0x8000000100, size=50,
                          type="FUNC", binding="LOCAL")
        current_mod.symbols["local_func"] = local_sym
        
        result = loader._resolve_symbol("local_func", current_mod)
        assert result is not None
        assert result.address == 0x8000000100
    
    def test_resolve_from_global_symbols(self, loader):
        """Should resolve from global symbols if not in current module."""
        from pyunidbg.loader.elf_loader import LoadedModule
        
        current_mod = LoadedModule(
            name="mylib",
            path=Path("/mylib.so"),
            base_address=0x8000000000,
            size=0x1000
        )
        
        # printf is in global symbols from fixture
        result = loader._resolve_symbol("printf", current_mod)
        assert result is not None
        assert result.name == "printf"
    
    def test_resolve_not_found(self, loader):
        """Should return None for unresolved symbol."""
        from pyunidbg.loader.elf_loader import LoadedModule
        
        current_mod = LoadedModule(
            name="mylib",
            path=Path("/mylib.so"),
            base_address=0x8000000000,
            size=0x1000
        )
        
        result = loader._resolve_symbol("nonexistent_symbol", current_mod)
        assert result is None


@pytest.mark.skip(
    reason="0.2.0 _apply_arm64_relocation now matches lief.ELF.Relocation.TYPE "
    "enums; tests still pass raw int relocation type values. Tracked in "
    "PyUniDbg issue \"Mock-based test suites need realignment for 0.2.0\"."
)
class TestELFLoaderApplyArm64Relocation:
    """Test ARM64 relocation application."""
    
    @pytest.fixture
    def loader(self):
        """Create ELF loader."""
        from pyunidbg.loader.elf_loader import ELFLoader
        from pyunidbg.core.constants import Architecture
        
        emu = Mock()
        emu.arch = Architecture.ARM64
        emu.memory = Mock()
        emu.pointer_size = 8
        return ELFLoader(emu)
    
    def test_relative_relocation(self, loader):
        """Should apply R_AARCH64_RELATIVE."""
        R_AARCH64_RELATIVE = 1027
        
        loader._apply_arm64_relocation(
            reloc_type=R_AARCH64_RELATIVE,
            target=0x8000,
            sym_value=0,
            addend=0x100,
            base=0x7000000000
        )
        
        # Should write base + addend
        loader._emulator.memory.write_u64.assert_called_once()
        call_args = loader._emulator.memory.write_u64.call_args[0]
        assert call_args[0] == 0x8000  # target
        assert call_args[1] == 0x7000000000 + 0x100  # base + addend
    
    def test_glob_dat_relocation(self, loader):
        """Should apply R_AARCH64_GLOB_DAT."""
        R_AARCH64_GLOB_DAT = 1025
        
        loader._apply_arm64_relocation(
            reloc_type=R_AARCH64_GLOB_DAT,
            target=0x8000,
            sym_value=0x9000,
            addend=0x10,
            base=0x7000000000
        )
        
        # Should write sym_value + addend
        call_args = loader._emulator.memory.write_u64.call_args[0]
        assert call_args[1] == 0x9000 + 0x10
    
    def test_jump_slot_relocation(self, loader):
        """Should apply R_AARCH64_JUMP_SLOT."""
        R_AARCH64_JUMP_SLOT = 1026
        
        loader._apply_arm64_relocation(
            reloc_type=R_AARCH64_JUMP_SLOT,
            target=0x8000,
            sym_value=0x9000,
            addend=0,
            base=0x7000000000
        )
        
        call_args = loader._emulator.memory.write_u64.call_args[0]
        assert call_args[1] == 0x9000
    
    def test_abs64_relocation(self, loader):
        """Should apply R_AARCH64_ABS64."""
        R_AARCH64_ABS64 = 257
        
        loader._apply_arm64_relocation(
            reloc_type=R_AARCH64_ABS64,
            target=0x8000,
            sym_value=0x5000,
            addend=0x20,
            base=0x7000000000
        )
        
        call_args = loader._emulator.memory.write_u64.call_args[0]
        assert call_args[1] == 0x5000 + 0x20


@pytest.mark.skip(
    reason="0.2.0 _apply_arm_relocation now matches lief.ELF.Relocation.TYPE "
    "enums; tests still pass raw int relocation type values. Tracked in "
    "PyUniDbg issue \"Mock-based test suites need realignment for 0.2.0\"."
)
class TestELFLoaderApplyArmRelocation:
    """Test ARM32 relocation application."""
    
    @pytest.fixture
    def loader(self):
        """Create ELF loader."""
        from pyunidbg.loader.elf_loader import ELFLoader
        from pyunidbg.core.constants import Architecture
        
        emu = Mock()
        emu.arch = Architecture.ARM
        emu.memory = Mock()
        emu.pointer_size = 4
        return ELFLoader(emu)
    
    def test_relative_relocation(self, loader):
        """Should apply R_ARM_RELATIVE."""
        R_ARM_RELATIVE = 23
        
        loader._apply_arm_relocation(
            reloc_type=R_ARM_RELATIVE,
            target=0x8000,
            sym_value=0,
            addend=0x100,
            base=0x70000000
        )
        
        loader._emulator.memory.write_u32.assert_called_once()
        call_args = loader._emulator.memory.write_u32.call_args[0]
        assert call_args[0] == 0x8000
        assert call_args[1] == 0x70000000 + 0x100
    
    def test_glob_dat_relocation(self, loader):
        """Should apply R_ARM_GLOB_DAT."""
        R_ARM_GLOB_DAT = 21
        
        loader._apply_arm_relocation(
            reloc_type=R_ARM_GLOB_DAT,
            target=0x8000,
            sym_value=0x9000,
            addend=0x10,
            base=0x70000000
        )
        
        call_args = loader._emulator.memory.write_u32.call_args[0]
        assert call_args[1] == 0x9000 + 0x10
    
    def test_jump_slot_relocation(self, loader):
        """Should apply R_ARM_JUMP_SLOT."""
        R_ARM_JUMP_SLOT = 22
        
        loader._apply_arm_relocation(
            reloc_type=R_ARM_JUMP_SLOT,
            target=0x8000,
            sym_value=0x9000,
            addend=0,
            base=0x70000000
        )
        
        call_args = loader._emulator.memory.write_u32.call_args[0]
        assert call_args[1] == 0x9000
    
    def test_abs32_relocation(self, loader):
        """Should apply R_ARM_ABS32."""
        R_ARM_ABS32 = 2
        
        loader._apply_arm_relocation(
            reloc_type=R_ARM_ABS32,
            target=0x8000,
            sym_value=0x5000,
            addend=0x20,
            base=0x70000000
        )
        
        call_args = loader._emulator.memory.write_u32.call_args[0]
        assert call_args[1] == 0x5000 + 0x20


class TestELFLoaderModuleManagement:
    """Test module and symbol management."""
    
    @pytest.fixture
    def loader_with_modules(self):
        """Create ELF loader with some modules."""
        from pyunidbg.loader.elf_loader import ELFLoader, LoadedModule, Symbol
        
        emu = Mock()
        emu.arch = "arm64"
        emu.memory = Mock()
        loader = ELFLoader(emu)
        
        # Add modules
        mod1 = LoadedModule(
            name="libc",
            path=Path("/system/lib64/libc.so"),
            base_address=0x7000000000,
            size=0x100000
        )
        sym1 = Symbol(name="printf", address=0x7000001000, size=100,
                     type="FUNC", binding="GLOBAL")
        mod1.symbols["printf"] = sym1
        
        mod2 = LoadedModule(
            name="libm",
            path=Path("/system/lib64/libm.so"),
            base_address=0x7100000000,
            size=0x50000
        )
        sym2 = Symbol(name="sin", address=0x7100001000, size=50,
                     type="FUNC", binding="GLOBAL")
        mod2.symbols["sin"] = sym2
        
        loader._modules["libc"] = mod1
        loader._modules["libm"] = mod2
        loader._global_symbols["printf"] = (mod1, sym1)
        loader._global_symbols["sin"] = (mod2, sym2)
        
        return loader
    
    def test_get_module_found(self, loader_with_modules):
        """Should get module by name."""
        mod = loader_with_modules.get_module("libc")
        assert mod is not None
        assert mod.name == "libc"
    
    def test_get_module_not_found(self, loader_with_modules):
        """Should return None for unknown module."""
        mod = loader_with_modules.get_module("nonexistent")
        assert mod is None
    
    def test_get_symbol_found(self, loader_with_modules):
        """Should get symbol from global table."""
        result = loader_with_modules.get_symbol("printf")
        assert result is not None
        mod, sym = result
        assert mod.name == "libc"
        assert sym.name == "printf"
    
    def test_get_symbol_not_found(self, loader_with_modules):
        """Should return None for unknown symbol."""
        result = loader_with_modules.get_symbol("nonexistent")
        assert result is None
    
    def test_list_modules(self, loader_with_modules):
        """Should list all loaded modules."""
        modules = loader_with_modules.list_modules()
        assert len(modules) == 2
        names = [m.name for m in modules]
        assert "libc" in names
        assert "libm" in names
    
    def test_list_symbols_all(self, loader_with_modules):
        """Should list all global symbols."""
        symbols = loader_with_modules.list_symbols()
        assert len(symbols) == 2
        names = [s.name for s in symbols]
        assert "printf" in names
        assert "sin" in names
    
    def test_list_symbols_by_module(self, loader_with_modules):
        """Should list symbols for specific module."""
        symbols = loader_with_modules.list_symbols("libc")
        assert len(symbols) == 1
        assert symbols[0].name == "printf"
    
    def test_list_symbols_unknown_module(self, loader_with_modules):
        """Should return empty list for unknown module."""
        symbols = loader_with_modules.list_symbols("nonexistent")
        assert symbols == []


class TestELFLoaderRunInitFunctions:
    """Test init function execution."""
    
    @pytest.fixture
    def loader(self):
        """Create ELF loader."""
        from pyunidbg.loader.elf_loader import ELFLoader
        
        emu = Mock()
        emu.arch = "arm64"
        emu.memory = Mock()
        emu.call = Mock()
        return ELFLoader(emu)
    
    def test_run_init_functions(self, loader):
        """Should call each init function."""
        from pyunidbg.loader.elf_loader import LoadedModule
        
        mod = LoadedModule(
            name="lib",
            path=Path("/lib.so"),
            base_address=0x1000,
            size=0x1000
        )
        mod.init_array = [0x1100, 0x1200, 0x1300]
        
        loader._run_init_functions(mod)
        
        assert loader._emulator.call.call_count == 3
    
    def test_run_init_functions_empty(self, loader):
        """Should handle empty init array."""
        from pyunidbg.loader.elf_loader import LoadedModule
        
        mod = LoadedModule(
            name="lib",
            path=Path("/lib.so"),
            base_address=0x1000,
            size=0x1000
        )
        mod.init_array = []
        
        loader._run_init_functions(mod)
        
        assert loader._emulator.call.call_count == 0
    
    def test_run_init_functions_handles_failure(self, loader):
        """Should continue on init function failure."""
        from pyunidbg.loader.elf_loader import LoadedModule
        
        mod = LoadedModule(
            name="lib",
            path=Path("/lib.so"),
            base_address=0x1000,
            size=0x1000
        )
        mod.init_array = [0x1100, 0x1200]
        
        # First call fails, second succeeds
        loader._emulator.call.side_effect = [Exception("Init failed"), None]
        
        # Should not raise
        loader._run_init_functions(mod)
        
        # Both should be attempted
        assert loader._emulator.call.call_count == 2


class TestELFLoaderProcessSymbols:
    """Test symbol processing."""
    
    @pytest.fixture
    def loader(self):
        """Create ELF loader."""
        from pyunidbg.loader.elf_loader import ELFLoader
        
        emu = Mock()
        emu.arch = "arm64"
        emu.memory = Mock()
        return ELFLoader(emu)
    
    def test_process_symbols_adds_to_module(self, loader):
        """Should add symbols to module."""
        from pyunidbg.loader.elf_loader import LoadedModule
        import lief
        
        # Create mock binary with symbols
        sym1 = Mock()
        sym1.name = "func1"
        sym1.value = 0x100
        sym1.size = 50
        sym1.type = lief.ELF.Symbol.TYPE.FUNC
        sym1.binding = lief.ELF.Symbol.BINDING.GLOBAL
        
        sym2 = Mock()
        sym2.name = "data1"
        sym2.value = 0x200
        sym2.size = 8
        sym2.type = lief.ELF.Symbol.TYPE.OBJECT
        sym2.binding = lief.ELF.Symbol.BINDING.LOCAL
        
        binary = Mock()
        binary.symbols = [sym1, sym2]
        
        mod = LoadedModule(
            name="lib",
            path=Path("/lib.so"),
            base_address=0x7000000000,
            size=0x1000
        )
        
        loader._process_symbols(binary, mod)
        
        assert "func1" in mod.symbols
        assert "data1" in mod.symbols
        assert mod.symbols["func1"].address == 0x7000000000 + 0x100
    
    def test_process_symbols_skips_empty_names(self, loader):
        """Should skip symbols with empty names."""
        from pyunidbg.loader.elf_loader import LoadedModule
        import lief
        
        sym = Mock()
        sym.name = ""
        sym.value = 0x100
        sym.size = 50
        sym.type = lief.ELF.Symbol.TYPE.FUNC
        sym.binding = lief.ELF.Symbol.BINDING.GLOBAL
        
        binary = Mock()
        binary.symbols = [sym]
        
        mod = LoadedModule(
            name="lib",
            path=Path("/lib.so"),
            base_address=0x7000000000,
            size=0x1000
        )
        
        loader._process_symbols(binary, mod)
        
        assert len(mod.symbols) == 0

