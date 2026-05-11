"""Comprehensive tests for ios/emulator.py to achieve 100% coverage."""

import pytest
from unittest.mock import Mock, MagicMock, patch


class TestiOSMemoryLayout:
    """Tests for iOSMemoryLayout constants."""
    
    def test_64bit_layout_constants(self):
        """Test 64-bit memory layout constants."""
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.TEXT_BASE_64 == 0x100000000
        assert iOSMemoryLayout.DYLD_BASE_64 == 0x7FFF00000000
        assert iOSMemoryLayout.STACK_TOP_64 == 0x7FFFFFFF0000
        assert iOSMemoryLayout.HEAP_BASE_64 == 0x120000000
        assert iOSMemoryLayout.DYLIB_BASE_64 == 0x180000000
    
    def test_32bit_layout_constants(self):
        """Test 32-bit memory layout constants."""
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.TEXT_BASE_32 == 0x4000
        assert iOSMemoryLayout.DYLD_BASE_32 == 0x1FE00000
        assert iOSMemoryLayout.STACK_TOP_32 == 0xC0000000
        assert iOSMemoryLayout.HEAP_BASE_32 == 0x02000000
        assert iOSMemoryLayout.DYLIB_BASE_32 == 0x30000000


class TestLoadedImage:
    """Tests for LoadedImage dataclass."""
    
    def test_loaded_image_creation(self):
        """Test LoadedImage creation."""
        from pyunidbg.ios.emulator import LoadedImage
        macho = Mock()
        image = LoadedImage(
            path="/usr/lib/libSystem.B.dylib",
            macho=macho,
            base_address=0x180000000,
            slide=0x1000,
            segments={"__TEXT": (0x180000000, 0x10000)},
            symbols={"_printf": 0x180001000}
        )
        assert image.path == "/usr/lib/libSystem.B.dylib"
        assert image.base_address == 0x180000000
        assert image.slide == 0x1000
        assert image.entry_point == 0
        assert image.initialized == False
    
    def test_loaded_image_with_entry_point(self):
        """Test LoadedImage with entry point."""
        from pyunidbg.ios.emulator import LoadedImage
        image = LoadedImage(
            path="/path/to/app",
            macho=Mock(),
            base_address=0x100000000,
            slide=0,
            segments={},
            symbols={},
            entry_point=0x100001000,
            initialized=True
        )
        assert image.entry_point == 0x100001000
        assert image.initialized == True


class TestDyldEmulatorInit:
    """Tests for DyldEmulator initialization."""
    
    @pytest.fixture
    def mock_ios_emulator(self):
        """Create mock iOS emulator."""
        ios = Mock()
        ios.emulator = Mock()
        return ios
    
    def test_creation(self, mock_ios_emulator):
        """Test DyldEmulator creation."""
        from pyunidbg.ios.emulator import DyldEmulator
        dyld = DyldEmulator(mock_ios_emulator)
        assert dyld.ios == mock_ios_emulator
        assert dyld.emu == mock_ios_emulator.emulator
        assert dyld.images == {}
        assert dyld.image_list == []
        assert dyld.symbol_cache == {}


class TestDyldEmulatorOperations:
    """Tests for DyldEmulator operations."""
    
    @pytest.fixture
    def dyld_emulator(self):
        """Create DyldEmulator instance."""
        from pyunidbg.ios.emulator import DyldEmulator
        ios = Mock()
        ios.emulator = Mock()
        ios.emulator.memory = Mock()
        return DyldEmulator(ios)
    
    def test_images_empty_initially(self, dyld_emulator):
        """Test images dict is empty initially."""
        assert len(dyld_emulator.images) == 0
    
    def test_image_list_empty_initially(self, dyld_emulator):
        """Test image list is empty initially."""
        assert len(dyld_emulator.image_list) == 0
    
    def test_symbol_cache_empty_initially(self, dyld_emulator):
        """Test symbol cache is empty initially."""
        assert len(dyld_emulator.symbol_cache) == 0


class TestiOSEmulatorConstants:
    """Tests that iOSEmulator can be imported and constants exist."""
    
    def test_imports(self):
        """Test all expected classes can be imported."""
        from pyunidbg.ios.emulator import (
            iOSMemoryLayout,
            LoadedImage,
            DyldEmulator,
        )
        assert iOSMemoryLayout is not None
        assert LoadedImage is not None
        assert DyldEmulator is not None


class TestLoadedImageSegments:
    """Tests for LoadedImage segment handling."""
    
    def test_multiple_segments(self):
        """Test LoadedImage with multiple segments."""
        from pyunidbg.ios.emulator import LoadedImage
        segments = {
            "__TEXT": (0x100000000, 0x10000),
            "__DATA": (0x100010000, 0x8000),
            "__LINKEDIT": (0x100018000, 0x4000),
        }
        image = LoadedImage(
            path="/test",
            macho=Mock(),
            base_address=0x100000000,
            slide=0,
            segments=segments,
            symbols={}
        )
        assert len(image.segments) == 3
        assert "__TEXT" in image.segments
        assert "__DATA" in image.segments
        assert "__LINKEDIT" in image.segments
    
    def test_segment_addresses(self):
        """Test segment address tuples."""
        from pyunidbg.ios.emulator import LoadedImage
        image = LoadedImage(
            path="/test",
            macho=Mock(),
            base_address=0x100000000,
            slide=0x1000,
            segments={"__TEXT": (0x100001000, 0x5000)},
            symbols={}
        )
        addr, size = image.segments["__TEXT"]
        assert addr == 0x100001000
        assert size == 0x5000


class TestLoadedImageSymbols:
    """Tests for LoadedImage symbol handling."""
    
    def test_multiple_symbols(self):
        """Test LoadedImage with multiple symbols."""
        from pyunidbg.ios.emulator import LoadedImage
        symbols = {
            "_main": 0x100001000,
            "_printf": 0x100002000,
            "_malloc": 0x100003000,
        }
        image = LoadedImage(
            path="/test",
            macho=Mock(),
            base_address=0x100000000,
            slide=0,
            segments={},
            symbols=symbols
        )
        assert len(image.symbols) == 3
        assert image.symbols["_main"] == 0x100001000
        assert image.symbols["_printf"] == 0x100002000
    
    def test_symbol_lookup(self):
        """Test looking up symbols."""
        from pyunidbg.ios.emulator import LoadedImage
        image = LoadedImage(
            path="/test",
            macho=Mock(),
            base_address=0x100000000,
            slide=0,
            segments={},
            symbols={"_test_func": 0x100005000}
        )
        assert "_test_func" in image.symbols
        assert image.symbols.get("_nonexistent") is None
