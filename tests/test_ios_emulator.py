"""Tests for iOS emulator module."""

import pytest
from unittest.mock import Mock, MagicMock, patch


# ============================================================================
# Tests for iOSMemoryLayout
# ============================================================================

class TestiOSMemoryLayout:
    """Tests for iOS memory layout constants."""
    
    def test_text_base_64(self):
        """Test 64-bit text base address."""
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.TEXT_BASE_64 == 0x100000000
    
    def test_dyld_base_64(self):
        """Test 64-bit dyld base address."""
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.DYLD_BASE_64 == 0x7FFF00000000
    
    def test_stack_top_64(self):
        """Test 64-bit stack top address."""
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.STACK_TOP_64 == 0x7FFFFFFF0000
    
    def test_heap_base_64(self):
        """Test 64-bit heap base address."""
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.HEAP_BASE_64 == 0x120000000
    
    def test_dylib_base_64(self):
        """Test 64-bit dylib base address."""
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.DYLIB_BASE_64 == 0x180000000
    
    def test_text_base_32(self):
        """Test 32-bit text base address."""
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.TEXT_BASE_32 == 0x4000
    
    def test_dyld_base_32(self):
        """Test 32-bit dyld base address."""
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.DYLD_BASE_32 == 0x1FE00000
    
    def test_stack_top_32(self):
        """Test 32-bit stack top address."""
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.STACK_TOP_32 == 0xC0000000
    
    def test_heap_base_32(self):
        """Test 32-bit heap base address."""
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.HEAP_BASE_32 == 0x02000000
    
    def test_dylib_base_32(self):
        """Test 32-bit dylib base address."""
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.DYLIB_BASE_32 == 0x30000000


# ============================================================================
# Tests for LoadedImage
# ============================================================================

class TestLoadedImage:
    """Tests for LoadedImage dataclass."""
    
    def test_creation(self):
        """Test creating a LoadedImage."""
        from pyunidbg.ios.emulator import LoadedImage
        
        mock_macho = Mock()
        image = LoadedImage(
            path="/app/binary",
            macho=mock_macho,
            base_address=0x100000000,
            slide=0,
            segments={},
            symbols={}
        )
        
        assert image.path == "/app/binary"
        assert image.base_address == 0x100000000
        assert image.slide == 0
    
    def test_default_entry_point(self):
        """Test default entry point is 0."""
        from pyunidbg.ios.emulator import LoadedImage
        
        mock_macho = Mock()
        image = LoadedImage(
            path="/app/binary",
            macho=mock_macho,
            base_address=0x100000000,
            slide=0,
            segments={},
            symbols={}
        )
        
        assert image.entry_point == 0
    
    def test_default_initialized(self):
        """Test default initialized is False."""
        from pyunidbg.ios.emulator import LoadedImage
        
        mock_macho = Mock()
        image = LoadedImage(
            path="/app/binary",
            macho=mock_macho,
            base_address=0x100000000,
            slide=0,
            segments={},
            symbols={}
        )
        
        assert image.initialized is False
    
    def test_with_segments(self):
        """Test LoadedImage with segments."""
        from pyunidbg.ios.emulator import LoadedImage
        
        mock_macho = Mock()
        segments = {
            "__TEXT": (0x100000000, 0x10000),
            "__DATA": (0x100010000, 0x5000)
        }
        
        image = LoadedImage(
            path="/app/binary",
            macho=mock_macho,
            base_address=0x100000000,
            slide=0,
            segments=segments,
            symbols={}
        )
        
        assert "__TEXT" in image.segments
        assert image.segments["__TEXT"] == (0x100000000, 0x10000)
    
    def test_with_symbols(self):
        """Test LoadedImage with symbols."""
        from pyunidbg.ios.emulator import LoadedImage
        
        mock_macho = Mock()
        symbols = {
            "_main": 0x100001000,
            "_my_func": 0x100002000
        }
        
        image = LoadedImage(
            path="/app/binary",
            macho=mock_macho,
            base_address=0x100000000,
            slide=0,
            segments={},
            symbols=symbols
        )
        
        assert "_main" in image.symbols
        assert image.symbols["_main"] == 0x100001000


# ============================================================================
# Tests for DyldEmulator
# ============================================================================

class TestDyldEmulator:
    """Tests for DyldEmulator class."""
    
    def test_images_dict_initialized(self):
        """Test images dict is initialized empty."""
        from pyunidbg.ios.emulator import DyldEmulator
        
        mock_ios = Mock()
        mock_ios.emulator = Mock()
        mock_ios.emulator.is_64bit = True
        mock_ios.emulator.memory = Mock()
        mock_ios.emulator.memory.alloc.return_value = 0x1000
        mock_ios.emulator.uc = Mock()
        
        dyld = DyldEmulator(mock_ios)
        assert dyld.images == {}
    
    def test_image_list_initialized(self):
        """Test image list is initialized empty."""
        from pyunidbg.ios.emulator import DyldEmulator
        
        mock_ios = Mock()
        mock_ios.emulator = Mock()
        mock_ios.emulator.is_64bit = True
        mock_ios.emulator.memory = Mock()
        mock_ios.emulator.memory.alloc.return_value = 0x1000
        mock_ios.emulator.uc = Mock()
        
        dyld = DyldEmulator(mock_ios)
        assert dyld.image_list == []
    
    def test_symbol_cache_initialized(self):
        """Test symbol cache is initialized empty."""
        from pyunidbg.ios.emulator import DyldEmulator
        
        mock_ios = Mock()
        mock_ios.emulator = Mock()
        mock_ios.emulator.is_64bit = True
        mock_ios.emulator.memory = Mock()
        mock_ios.emulator.memory.alloc.return_value = 0x1000
        mock_ios.emulator.uc = Mock()
        
        dyld = DyldEmulator(mock_ios)
        assert dyld.symbol_cache == {}
    
    def test_next_lib_address_64bit(self):
        """Test next lib address for 64-bit."""
        from pyunidbg.ios.emulator import DyldEmulator, iOSMemoryLayout
        
        mock_ios = Mock()
        mock_ios.emulator = Mock()
        mock_ios.emulator.is_64bit = True
        mock_ios.emulator.memory = Mock()
        mock_ios.emulator.memory.alloc.return_value = 0x1000
        mock_ios.emulator.uc = Mock()
        
        dyld = DyldEmulator(mock_ios)
        assert dyld.next_lib_address == iOSMemoryLayout.DYLIB_BASE_64
    
    def test_next_lib_address_32bit(self):
        """Test next lib address for 32-bit."""
        from pyunidbg.ios.emulator import DyldEmulator, iOSMemoryLayout
        
        mock_ios = Mock()
        mock_ios.emulator = Mock()
        mock_ios.emulator.is_64bit = False
        mock_ios.emulator.memory = Mock()
        mock_ios.emulator.memory.alloc.return_value = 0x1000
        mock_ios.emulator.uc = Mock()
        
        dyld = DyldEmulator(mock_ios)
        assert dyld.next_lib_address == iOSMemoryLayout.DYLIB_BASE_32
    
    def test_stub_handlers_initialized(self):
        """Test stub handlers dict is initialized."""
        from pyunidbg.ios.emulator import DyldEmulator
        
        mock_ios = Mock()
        mock_ios.emulator = Mock()
        mock_ios.emulator.is_64bit = True
        mock_ios.emulator.memory = Mock()
        mock_ios.emulator.memory.alloc.return_value = 0x1000
        mock_ios.emulator.uc = Mock()
        
        dyld = DyldEmulator(mock_ios)
        assert dyld.stub_handlers == {}


# ============================================================================
# Tests for iOSEmulator
# ============================================================================

class TestiOSEmulator:
    """Tests for iOSEmulator class."""
    
    @patch('pyunidbg.ios.emulator.DarwinSyscallHandler')
    @patch('pyunidbg.ios.emulator.ObjCRuntime')
    @patch('pyunidbg.ios.emulator.DyldEmulator')
    def test_initialization(self, mock_dyld, mock_objc, mock_syscall):
        """Test iOSEmulator initialization."""
        from pyunidbg.ios.emulator import iOSEmulator
        
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.memory = Mock()
        mock_emu.uc = Mock()
        
        ios = iOSEmulator(mock_emu)
        
        assert ios.emulator is mock_emu
        assert mock_syscall.called
        assert mock_objc.called
        assert mock_dyld.called
    
    @patch('pyunidbg.ios.emulator.DarwinSyscallHandler')
    @patch('pyunidbg.ios.emulator.ObjCRuntime')
    @patch('pyunidbg.ios.emulator.DyldEmulator')
    def test_default_bundle_id(self, mock_dyld, mock_objc, mock_syscall):
        """Test default bundle ID."""
        from pyunidbg.ios.emulator import iOSEmulator
        
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.memory = Mock()
        mock_emu.uc = Mock()
        
        ios = iOSEmulator(mock_emu)
        assert ios.bundle_id == "com.example.app"
    
    @patch('pyunidbg.ios.emulator.DarwinSyscallHandler')
    @patch('pyunidbg.ios.emulator.ObjCRuntime')
    @patch('pyunidbg.ios.emulator.DyldEmulator')
    def test_default_app_path(self, mock_dyld, mock_objc, mock_syscall):
        """Test default app path."""
        from pyunidbg.ios.emulator import iOSEmulator
        
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.memory = Mock()
        mock_emu.uc = Mock()
        
        ios = iOSEmulator(mock_emu)
        assert "/var/containers/Bundle/Application" in ios.app_path
    
    @patch('pyunidbg.ios.emulator.DarwinSyscallHandler')
    @patch('pyunidbg.ios.emulator.ObjCRuntime')
    @patch('pyunidbg.ios.emulator.DyldEmulator')
    def test_default_data_path(self, mock_dyld, mock_objc, mock_syscall):
        """Test default data path."""
        from pyunidbg.ios.emulator import iOSEmulator
        
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.memory = Mock()
        mock_emu.uc = Mock()
        
        ios = iOSEmulator(mock_emu)
        assert "/var/mobile/Containers/Data/Application" in ios.data_path
    
    @patch('pyunidbg.ios.emulator.DarwinSyscallHandler')
    @patch('pyunidbg.ios.emulator.ObjCRuntime')
    @patch('pyunidbg.ios.emulator.DyldEmulator')
    def test_main_image_starts_none(self, mock_dyld, mock_objc, mock_syscall):
        """Test main image starts as None."""
        from pyunidbg.ios.emulator import iOSEmulator
        
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.memory = Mock()
        mock_emu.uc = Mock()
        
        ios = iOSEmulator(mock_emu)
        assert ios.main_image is None
    
    @patch('pyunidbg.ios.emulator.DarwinSyscallHandler')
    @patch('pyunidbg.ios.emulator.ObjCRuntime')
    @patch('pyunidbg.ios.emulator.DyldEmulator')
    def test_hooks_dict_initialized(self, mock_dyld, mock_objc, mock_syscall):
        """Test hooks dict is initialized."""
        from pyunidbg.ios.emulator import iOSEmulator
        
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.memory = Mock()
        mock_emu.uc = Mock()
        
        ios = iOSEmulator(mock_emu)
        # hooks should be populated with stubs
        assert isinstance(ios.hooks, dict)


# ============================================================================
# Tests for iOSEmulator methods
# ============================================================================

class TestiOSEmulatorMethods:
    """Tests for iOSEmulator methods."""
    
    @patch('pyunidbg.ios.emulator.DarwinSyscallHandler')
    @patch('pyunidbg.ios.emulator.ObjCRuntime')
    @patch('pyunidbg.ios.emulator.DyldEmulator')
    def test_find_symbol_adds_underscore(self, mock_dyld, mock_objc, mock_syscall):
        """Test find_symbol adds underscore prefix."""
        from pyunidbg.ios.emulator import iOSEmulator
        
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.memory = Mock()
        mock_emu.uc = Mock()
        
        ios = iOSEmulator(mock_emu)
        mock_dyld_instance = mock_dyld.return_value
        mock_dyld_instance.resolve_symbol.return_value = 0x1000
        
        ios.find_symbol("main")
        mock_dyld_instance.resolve_symbol.assert_called_with("_main")
    
    @patch('pyunidbg.ios.emulator.DarwinSyscallHandler')
    @patch('pyunidbg.ios.emulator.ObjCRuntime')
    @patch('pyunidbg.ios.emulator.DyldEmulator')
    def test_find_symbol_preserves_underscore(self, mock_dyld, mock_objc, mock_syscall):
        """Test find_symbol preserves existing underscore."""
        from pyunidbg.ios.emulator import iOSEmulator
        
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.memory = Mock()
        mock_emu.uc = Mock()
        
        ios = iOSEmulator(mock_emu)
        mock_dyld_instance = mock_dyld.return_value
        mock_dyld_instance.resolve_symbol.return_value = 0x1000
        
        ios.find_symbol("_main")
        mock_dyld_instance.resolve_symbol.assert_called_with("_main")
    
    @patch('pyunidbg.ios.emulator.DarwinSyscallHandler')
    @patch('pyunidbg.ios.emulator.ObjCRuntime')
    @patch('pyunidbg.ios.emulator.DyldEmulator')
    def test_call_function_uses_hook(self, mock_dyld, mock_objc, mock_syscall):
        """Test call_function uses hook if available."""
        from pyunidbg.ios.emulator import iOSEmulator
        
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.memory = Mock()
        mock_emu.uc = Mock()
        
        ios = iOSEmulator(mock_emu)
        
        # Add a hook
        ios.hooks["_test_func"] = lambda x: 42
        
        result = ios.call_function("test_func", 1)
        assert result == 42


# ============================================================================
# Tests for stub handlers setup
# ============================================================================

class TestiOSEmulatorStubs:
    """Tests for iOSEmulator stub setup."""
    
    @patch('pyunidbg.ios.emulator.DarwinSyscallHandler')
    @patch('pyunidbg.ios.emulator.ObjCRuntime')
    @patch('pyunidbg.ios.emulator.DyldEmulator')
    def test_nslog_stub_registered(self, mock_dyld, mock_objc, mock_syscall):
        """Test NSLog stub is registered."""
        from pyunidbg.ios.emulator import iOSEmulator
        
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.memory = Mock()
        mock_emu.uc = Mock()
        
        ios = iOSEmulator(mock_emu)
        assert "_NSLog" in ios.hooks
    
    @patch('pyunidbg.ios.emulator.DarwinSyscallHandler')
    @patch('pyunidbg.ios.emulator.ObjCRuntime')
    @patch('pyunidbg.ios.emulator.DyldEmulator')
    def test_printf_stub_registered(self, mock_dyld, mock_objc, mock_syscall):
        """Test printf stub is registered."""
        from pyunidbg.ios.emulator import iOSEmulator
        
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.memory = Mock()
        mock_emu.uc = Mock()
        
        ios = iOSEmulator(mock_emu)
        assert "_printf" in ios.hooks
    
    @patch('pyunidbg.ios.emulator.DarwinSyscallHandler')
    @patch('pyunidbg.ios.emulator.ObjCRuntime')
    @patch('pyunidbg.ios.emulator.DyldEmulator')
    def test_malloc_stub_registered(self, mock_dyld, mock_objc, mock_syscall):
        """Test malloc stub is registered."""
        from pyunidbg.ios.emulator import iOSEmulator
        
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.memory = Mock()
        mock_emu.uc = Mock()
        
        ios = iOSEmulator(mock_emu)
        assert "_malloc" in ios.hooks
    
    @patch('pyunidbg.ios.emulator.DarwinSyscallHandler')
    @patch('pyunidbg.ios.emulator.ObjCRuntime')
    @patch('pyunidbg.ios.emulator.DyldEmulator')
    def test_objc_msgSend_stub_registered(self, mock_dyld, mock_objc, mock_syscall):
        """Test objc_msgSend stub is registered."""
        from pyunidbg.ios.emulator import iOSEmulator
        
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.memory = Mock()
        mock_emu.uc = Mock()
        
        ios = iOSEmulator(mock_emu)
        assert "_objc_msgSend" in ios.hooks
