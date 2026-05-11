"""Comprehensive tests for pyunidbg/ios/emulator.py to achieve high coverage."""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock
from dataclasses import dataclass


class TestiOSMemoryLayout:
    """Tests for iOSMemoryLayout constants."""
    
    def test_text_base_64(self):
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.TEXT_BASE_64 == 0x100000000

    def test_dyld_base_64(self):
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.DYLD_BASE_64 == 0x7FFF00000000

    def test_stack_top_64(self):
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.STACK_TOP_64 == 0x7FFFFFFF0000

    def test_heap_base_64(self):
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.HEAP_BASE_64 == 0x120000000

    def test_dylib_base_64(self):
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.DYLIB_BASE_64 == 0x180000000

    def test_text_base_32(self):
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.TEXT_BASE_32 == 0x4000

    def test_dyld_base_32(self):
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.DYLD_BASE_32 == 0x1FE00000

    def test_stack_top_32(self):
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.STACK_TOP_32 == 0xC0000000

    def test_heap_base_32(self):
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.HEAP_BASE_32 == 0x02000000

    def test_dylib_base_32(self):
        from pyunidbg.ios.emulator import iOSMemoryLayout
        assert iOSMemoryLayout.DYLIB_BASE_32 == 0x30000000


class TestLoadedImage:
    """Tests for LoadedImage dataclass."""
    
    def test_creation(self):
        from pyunidbg.ios.emulator import LoadedImage
        macho = MagicMock()
        img = LoadedImage(
            path="/test/binary",
            macho=macho,
            base_address=0x100000000,
            slide=0x1000,
            segments={"__TEXT": (0x100000000, 0x10000)},
            symbols={"_main": 0x100001000}
        )
        assert img.path == "/test/binary"
        assert img.base_address == 0x100000000
        assert img.slide == 0x1000

    def test_default_entry_point(self):
        from pyunidbg.ios.emulator import LoadedImage
        macho = MagicMock()
        img = LoadedImage(
            path="/test",
            macho=macho,
            base_address=0,
            slide=0,
            segments={},
            symbols={}
        )
        assert img.entry_point == 0

    def test_default_initialized(self):
        from pyunidbg.ios.emulator import LoadedImage
        macho = MagicMock()
        img = LoadedImage(
            path="/test",
            macho=macho,
            base_address=0,
            slide=0,
            segments={},
            symbols={}
        )
        assert img.initialized == False


@pytest.fixture
def mock_emulator_64():
    """Create a mock 64-bit emulator."""
    emu = MagicMock()
    emu.is_64bit = True
    emu.pointer_size = 8
    emu.memory.alloc.return_value = 0x1000000
    emu.memory.read_ptr.return_value = 0
    emu.memory.read_string.return_value = "test"
    emu.memory.write.return_value = None
    emu.uc.mem_map.return_value = None
    emu.add_interrupt_handler.return_value = None
    emu.call.return_value = None
    emu.uc.reg_write.return_value = None
    emu.uc.reg_read.return_value = 0
    return emu


@pytest.fixture
def mock_emulator_32():
    """Create a mock 32-bit emulator."""
    emu = MagicMock()
    emu.is_64bit = False
    emu.pointer_size = 4
    emu.memory.alloc.return_value = 0x1000000
    emu.memory.read_ptr.return_value = 0
    emu.memory.read_string.return_value = "test"
    emu.memory.write.return_value = None
    emu.uc.mem_map.return_value = None
    emu.add_interrupt_handler.return_value = None
    emu.call.return_value = None
    emu.uc.reg_write.return_value = None
    emu.uc.reg_read.return_value = 0
    return emu


class TestDyldEmulatorCreation:
    """Tests for DyldEmulator creation."""
    
    def test_creation_64bit(self, mock_emulator_64):
        from pyunidbg.ios.emulator import DyldEmulator, iOSEmulator, iOSMemoryLayout
        with patch.object(iOSEmulator, '__init__', lambda self, emu: None):
            ios = iOSEmulator.__new__(iOSEmulator)
            ios.emulator = mock_emulator_64
            dyld = DyldEmulator(ios)
            assert dyld.next_lib_address == iOSMemoryLayout.DYLIB_BASE_64

    def test_creation_32bit(self, mock_emulator_32):
        from pyunidbg.ios.emulator import DyldEmulator, iOSEmulator, iOSMemoryLayout
        with patch.object(iOSEmulator, '__init__', lambda self, emu: None):
            ios = iOSEmulator.__new__(iOSEmulator)
            ios.emulator = mock_emulator_32
            dyld = DyldEmulator(ios)
            assert dyld.next_lib_address == iOSMemoryLayout.DYLIB_BASE_32

    def test_initial_state(self, mock_emulator_64):
        from pyunidbg.ios.emulator import DyldEmulator, iOSEmulator
        with patch.object(iOSEmulator, '__init__', lambda self, emu: None):
            ios = iOSEmulator.__new__(iOSEmulator)
            ios.emulator = mock_emulator_64
            dyld = DyldEmulator(ios)
            assert dyld.images == {}
            assert dyld.image_list == []
            assert dyld.symbol_cache == {}


class TestDyldEmulatorSymbols:
    """Tests for DyldEmulator symbol operations."""
    
    def test_resolve_symbol_cached(self, mock_emulator_64):
        from pyunidbg.ios.emulator import DyldEmulator, iOSEmulator
        with patch.object(iOSEmulator, '__init__', lambda self, emu: None):
            ios = iOSEmulator.__new__(iOSEmulator)
            ios.emulator = mock_emulator_64
            dyld = DyldEmulator(ios)
            dyld.symbol_cache['_test'] = 0x12345
            result = dyld.resolve_symbol('_test')
            assert result == 0x12345

    def test_resolve_symbol_from_image(self, mock_emulator_64):
        from pyunidbg.ios.emulator import DyldEmulator, iOSEmulator, LoadedImage
        with patch.object(iOSEmulator, '__init__', lambda self, emu: None):
            ios = iOSEmulator.__new__(iOSEmulator)
            ios.emulator = mock_emulator_64
            dyld = DyldEmulator(ios)
            
            # Add an image with the symbol
            img = LoadedImage(
                path="/test",
                macho=MagicMock(),
                base_address=0,
                slide=0,
                segments={},
                symbols={"_myFunc": 0x5000}
            )
            dyld.image_list.append(img)
            
            result = dyld.resolve_symbol("_myFunc")
            assert result == 0x5000

    def test_create_stub_64bit(self, mock_emulator_64):
        from pyunidbg.ios.emulator import DyldEmulator, iOSEmulator
        with patch.object(iOSEmulator, '__init__', lambda self, emu: None):
            ios = iOSEmulator.__new__(iOSEmulator)
            ios.emulator = mock_emulator_64
            dyld = DyldEmulator(ios)
            
            stub = dyld._create_stub("_unknownFunc")
            assert stub == 0x1000000
            assert "_unknownFunc" in dyld.symbol_cache


class TestDyldEmulatorLibraryPath:
    """Tests for DyldEmulator library path resolution."""
    
    def test_resolve_absolute_path_not_exists(self, mock_emulator_64):
        from pyunidbg.ios.emulator import DyldEmulator, iOSEmulator
        with patch.object(iOSEmulator, '__init__', lambda self, emu: None):
            ios = iOSEmulator.__new__(iOSEmulator)
            ios.emulator = mock_emulator_64
            dyld = DyldEmulator(ios)
            result = dyld._resolve_library_path("/nonexistent/path")
            assert result is None

    def test_resolve_relative_path_not_found(self, mock_emulator_64):
        from pyunidbg.ios.emulator import DyldEmulator, iOSEmulator
        with patch.object(iOSEmulator, '__init__', lambda self, emu: None):
            ios = iOSEmulator.__new__(iOSEmulator)
            ios.emulator = mock_emulator_64
            dyld = DyldEmulator(ios)
            result = dyld._resolve_library_path("libNotExist.dylib")
            assert result is None


class TestDyldEmulatorLoadLibrary:
    """Tests for DyldEmulator library loading."""
    
    def test_load_library_not_found(self, mock_emulator_64):
        from pyunidbg.ios.emulator import DyldEmulator, iOSEmulator
        with patch.object(iOSEmulator, '__init__', lambda self, emu: None):
            ios = iOSEmulator.__new__(iOSEmulator)
            ios.emulator = mock_emulator_64
            dyld = DyldEmulator(ios)
            result = dyld.load_library("/nonexistent/lib.dylib")
            assert result is None

    def test_load_library_already_loaded(self, mock_emulator_64):
        from pyunidbg.ios.emulator import DyldEmulator, iOSEmulator, LoadedImage
        with patch.object(iOSEmulator, '__init__', lambda self, emu: None):
            ios = iOSEmulator.__new__(iOSEmulator)
            ios.emulator = mock_emulator_64
            dyld = DyldEmulator(ios)
            
            # Pre-load an image
            img = LoadedImage(
                path="/System/Library/Frameworks/Foundation.framework/Foundation",
                macho=MagicMock(),
                base_address=0x180000000,
                slide=0,
                segments={},
                symbols={}
            )
            dyld.images[img.path] = img
            
            # Try to load same library
            result = dyld.load_library("/System/Library/Frameworks/Foundation.framework/Foundation")
            assert result == img


class TestDyldEmulatorInitializers:
    """Tests for DyldEmulator initializer running."""
    
    def test_run_initializers_already_initialized(self, mock_emulator_64):
        from pyunidbg.ios.emulator import DyldEmulator, iOSEmulator, LoadedImage
        with patch.object(iOSEmulator, '__init__', lambda self, emu: None):
            ios = iOSEmulator.__new__(iOSEmulator)
            ios.emulator = mock_emulator_64
            dyld = DyldEmulator(ios)
            
            img = LoadedImage(
                path="/test",
                macho=MagicMock(),
                base_address=0,
                slide=0,
                segments={},
                symbols={},
                initialized=True
            )
            
            # Should not run again
            dyld.run_initializers(img)
            assert img.initialized == True


class TestiOSEmulatorCreation:
    """Tests for iOSEmulator creation."""
    
    def test_creation_64bit(self, mock_emulator_64):
        from pyunidbg.ios.emulator import iOSEmulator
        with patch('pyunidbg.ios.emulator.DarwinSyscallHandler'):
            with patch('pyunidbg.ios.emulator.ObjCRuntime'):
                with patch('pyunidbg.ios.emulator.DyldEmulator'):
                    ios = iOSEmulator(mock_emulator_64)
                    assert ios.emulator == mock_emulator_64
                    assert ios.bundle_id == "com.example.app"

    def test_default_paths(self, mock_emulator_64):
        from pyunidbg.ios.emulator import iOSEmulator
        with patch('pyunidbg.ios.emulator.DarwinSyscallHandler'):
            with patch('pyunidbg.ios.emulator.ObjCRuntime'):
                with patch('pyunidbg.ios.emulator.DyldEmulator'):
                    ios = iOSEmulator(mock_emulator_64)
                    assert "/var/containers/Bundle/Application" in ios.app_path
                    assert "/var/mobile/Containers/Data/Application" in ios.data_path


class TestiOSEmulatorSVC:
    """Tests for SVC handling."""
    
    def test_handle_svc_intno_2(self, mock_emulator_64):
        from pyunidbg.ios.emulator import iOSEmulator
        with patch('pyunidbg.ios.emulator.DarwinSyscallHandler') as MockSyscall:
            with patch('pyunidbg.ios.emulator.ObjCRuntime'):
                with patch('pyunidbg.ios.emulator.DyldEmulator'):
                    ios = iOSEmulator(mock_emulator_64)
                    ios.syscall = MagicMock()
                    
                    uc = MagicMock()
                    ios._handle_svc(uc, 2, None)
                    ios.syscall.handle_syscall.assert_called_once()

    def test_handle_svc_other_intno(self, mock_emulator_64):
        from pyunidbg.ios.emulator import iOSEmulator
        with patch('pyunidbg.ios.emulator.DarwinSyscallHandler'):
            with patch('pyunidbg.ios.emulator.ObjCRuntime'):
                with patch('pyunidbg.ios.emulator.DyldEmulator'):
                    ios = iOSEmulator(mock_emulator_64)
                    ios.syscall = MagicMock()
                    
                    uc = MagicMock()
                    ios._handle_svc(uc, 1, None)
                    ios.syscall.handle_syscall.assert_not_called()


class TestiOSEmulatorStubs:
    """Tests for iOSEmulator stub implementations."""
    
    @pytest.fixture
    def ios_emu(self, mock_emulator_64):
        from pyunidbg.ios.emulator import iOSEmulator
        with patch('pyunidbg.ios.emulator.DarwinSyscallHandler'):
            with patch('pyunidbg.ios.emulator.ObjCRuntime'):
                with patch('pyunidbg.ios.emulator.DyldEmulator'):
                    ios = iOSEmulator(mock_emulator_64)
                    return ios

    def test_stub_NSLog(self, ios_emu):
        result = ios_emu._stub_NSLog(0x1000)
        assert result == 0

    def test_stub_printf(self, ios_emu):
        ios_emu.emulator.memory.read_string.return_value = "Hello"
        result = ios_emu._stub_printf(0x1000)
        assert result == 5

    def test_stub_puts(self, ios_emu):
        ios_emu.emulator.memory.read_string.return_value = "World"
        result = ios_emu._stub_puts(0x1000)
        assert result == 5

    def test_stub_malloc(self, ios_emu):
        ios_emu.emulator.memory.alloc.return_value = 0x2000
        result = ios_emu._stub_malloc(100)
        assert result == 0x2000

    def test_stub_free(self, ios_emu):
        result = ios_emu._stub_free(0x2000)
        assert result == 0

    def test_stub_memcpy(self, ios_emu):
        ios_emu.emulator.memory.read.return_value = b"data"
        result = ios_emu._stub_memcpy(0x1000, 0x2000, 4)
        assert result == 0x1000

    def test_stub_memset(self, ios_emu):
        result = ios_emu._stub_memset(0x1000, 0x41, 10)
        assert result == 0x1000

    def test_stub_strlen(self, ios_emu):
        ios_emu.emulator.memory.read_string.return_value = "test"
        result = ios_emu._stub_strlen(0x1000)
        assert result == 4

    def test_stub_strcmp_equal(self, ios_emu):
        ios_emu.emulator.memory.read_string.side_effect = ["abc", "abc"]
        result = ios_emu._stub_strcmp(0x1000, 0x2000)
        assert result == 0

    def test_stub_strcmp_less(self, ios_emu):
        ios_emu.emulator.memory.read_string.side_effect = ["abc", "def"]
        result = ios_emu._stub_strcmp(0x1000, 0x2000)
        assert result == -1

    def test_stub_strcmp_greater(self, ios_emu):
        ios_emu.emulator.memory.read_string.side_effect = ["xyz", "abc"]
        result = ios_emu._stub_strcmp(0x1000, 0x2000)
        assert result == 1

    def test_stub_strcpy(self, ios_emu):
        ios_emu.emulator.memory.read_string.return_value = "hello"
        result = ios_emu._stub_strcpy(0x1000, 0x2000)
        assert result == 0x1000

    def test_stub_objc_retain(self, ios_emu):
        ios_emu.objc = MagicMock()
        mock_obj = MagicMock()
        mock_obj.retain_count = 1
        ios_emu.objc.get_object.return_value = mock_obj
        
        result = ios_emu._stub_objc_retain(0x5000)
        assert result == 0x5000
        assert mock_obj.retain_count == 2

    def test_stub_objc_retain_nonexistent(self, ios_emu):
        ios_emu.objc = MagicMock()
        ios_emu.objc.get_object.return_value = None
        result = ios_emu._stub_objc_retain(0x5000)
        assert result == 0x5000

    def test_stub_objc_release(self, ios_emu):
        ios_emu.objc = MagicMock()
        mock_obj = MagicMock()
        ios_emu.objc.get_object.return_value = mock_obj
        
        result = ios_emu._stub_objc_release(0x5000)
        assert result == 0
        ios_emu.objc.release_object.assert_called_once_with(mock_obj)

    def test_stub_objc_autorelease(self, ios_emu):
        result = ios_emu._stub_objc_autorelease(0x5000)
        assert result == 0x5000

    def test_stub_SecItemCopyMatching(self, ios_emu):
        result = ios_emu._stub_SecItemCopyMatching(0x1000, 0x2000)
        assert result == -25300  # errSecItemNotFound

    def test_stub_SecItemAdd(self, ios_emu):
        result = ios_emu._stub_SecItemAdd(0x1000, 0x2000)
        assert result == 0


class TestiOSEmulatorObjC:
    """Tests for Objective-C related methods."""
    
    @pytest.fixture
    def ios_emu(self, mock_emulator_64):
        from pyunidbg.ios.emulator import iOSEmulator
        with patch('pyunidbg.ios.emulator.DarwinSyscallHandler'):
            with patch('pyunidbg.ios.emulator.ObjCRuntime'):
                with patch('pyunidbg.ios.emulator.DyldEmulator'):
                    ios = iOSEmulator(mock_emulator_64)
                    ios.objc = MagicMock()
                    return ios

    def test_call_objc_method(self, ios_emu):
        ios_emu.objc.msg_send.return_value = 42
        result = ios_emu.call_objc_method(0x1000, "doSomething", 1, 2)
        assert result == 42
        ios_emu.objc.msg_send.assert_called_once_with(0x1000, "doSomething", 1, 2)

    def test_get_objc_class(self, ios_emu):
        mock_cls = MagicMock()
        ios_emu.objc.get_class.return_value = mock_cls
        result = ios_emu.get_objc_class("NSString")
        assert result == mock_cls

    def test_create_objc_object(self, ios_emu):
        mock_cls = MagicMock()
        mock_obj = MagicMock()
        mock_obj.address = 0x6000
        ios_emu.objc.get_class.return_value = mock_cls
        ios_emu.objc.alloc_object.return_value = mock_obj
        
        result = ios_emu.create_objc_object("NSString")
        assert result == 0x6000

    def test_create_objc_object_not_found(self, ios_emu):
        ios_emu.objc.get_class.return_value = None
        with pytest.raises(ValueError, match="Class not found"):
            ios_emu.create_objc_object("NonexistentClass")

    def test_create_nsstring(self, ios_emu):
        ios_emu.objc._create_nsstring.return_value = 0x7000
        result = ios_emu.create_nsstring("hello")
        assert result == 0x7000


class TestiOSEmulatorSymbols:
    """Tests for symbol resolution."""
    
    @pytest.fixture
    def ios_emu(self, mock_emulator_64):
        from pyunidbg.ios.emulator import iOSEmulator
        with patch('pyunidbg.ios.emulator.DarwinSyscallHandler'):
            with patch('pyunidbg.ios.emulator.ObjCRuntime'):
                with patch('pyunidbg.ios.emulator.DyldEmulator'):
                    ios = iOSEmulator(mock_emulator_64)
                    ios.dyld = MagicMock()
                    return ios

    def test_find_symbol_without_underscore(self, ios_emu):
        ios_emu.dyld.resolve_symbol.return_value = 0x12345
        result = ios_emu.find_symbol("main")
        ios_emu.dyld.resolve_symbol.assert_called_with("_main")
        assert result == 0x12345

    def test_find_symbol_with_underscore(self, ios_emu):
        ios_emu.dyld.resolve_symbol.return_value = 0x12345
        result = ios_emu.find_symbol("_main")
        ios_emu.dyld.resolve_symbol.assert_called_with("_main")

    def test_get_symbol_name_found(self, ios_emu):
        from pyunidbg.ios.emulator import LoadedImage
        img = LoadedImage(
            path="/test",
            macho=MagicMock(),
            base_address=0,
            slide=0,
            segments={},
            symbols={"_main": 0x1000, "_foo": 0x2000}
        )
        ios_emu.dyld.image_list = [img]
        
        result = ios_emu.get_symbol_name(0x1000)
        assert result == "_main"

    def test_get_symbol_name_not_found(self, ios_emu):
        ios_emu.dyld.image_list = []
        result = ios_emu.get_symbol_name(0x9999)
        assert result is None


class TestiOSEmulatorFunctionCalls:
    """Tests for function calling."""
    
    @pytest.fixture
    def ios_emu(self, mock_emulator_64):
        from pyunidbg.ios.emulator import iOSEmulator
        with patch('pyunidbg.ios.emulator.DarwinSyscallHandler'):
            with patch('pyunidbg.ios.emulator.ObjCRuntime'):
                with patch('pyunidbg.ios.emulator.DyldEmulator'):
                    ios = iOSEmulator(mock_emulator_64)
                    ios.dyld = MagicMock()
                    return ios

    def test_call_function_with_hook(self, ios_emu):
        def mock_hook(*args):
            return 42
        ios_emu.hooks['_test'] = mock_hook
        result = ios_emu.call_function("test", 1, 2, 3)
        assert result == 42

    def test_call_function_not_found(self, ios_emu):
        ios_emu.dyld.resolve_symbol.return_value = 0
        with pytest.raises(ValueError, match="Function not found"):
            ios_emu.call_function("nonexistent")


class TestiOSEmulatorCallAddress:
    """Tests for call_address method."""
    
    @pytest.fixture
    def ios_emu_64(self, mock_emulator_64):
        from pyunidbg.ios.emulator import iOSEmulator
        with patch('pyunidbg.ios.emulator.DarwinSyscallHandler'):
            with patch('pyunidbg.ios.emulator.ObjCRuntime'):
                with patch('pyunidbg.ios.emulator.DyldEmulator'):
                    ios = iOSEmulator(mock_emulator_64)
                    return ios

    @pytest.fixture
    def ios_emu_32(self, mock_emulator_32):
        from pyunidbg.ios.emulator import iOSEmulator
        with patch('pyunidbg.ios.emulator.DarwinSyscallHandler'):
            with patch('pyunidbg.ios.emulator.ObjCRuntime'):
                with patch('pyunidbg.ios.emulator.DyldEmulator'):
                    ios = iOSEmulator(mock_emulator_32)
                    return ios

    def test_call_address_64bit_few_args(self, ios_emu_64):
        ios_emu_64.emulator.uc.reg_read.return_value = 100
        result = ios_emu_64.call_address(0x1000, 1, 2, 3)
        assert result == 100

    def test_call_address_64bit_many_args(self, ios_emu_64):
        ios_emu_64.emulator.uc.reg_read.return_value = 200
        # More than 8 args to hit stack path
        args = list(range(10))
        result = ios_emu_64.call_address(0x1000, *args)
        assert result == 200

    def test_call_address_32bit_few_args(self, ios_emu_32):
        ios_emu_32.emulator.uc.reg_read.return_value = 50
        result = ios_emu_32.call_address(0x1000, 1, 2)
        assert result == 50

    def test_call_address_32bit_many_args(self, ios_emu_32):
        ios_emu_32.emulator.uc.reg_read.return_value = 75
        # More than 4 args to hit stack path
        args = list(range(6))
        result = ios_emu_32.call_address(0x1000, *args)
        assert result == 75


class TestiOSEmulatorMoreStubs:
    """More stub tests."""
    
    @pytest.fixture
    def ios_emu(self, mock_emulator_64):
        from pyunidbg.ios.emulator import iOSEmulator
        with patch('pyunidbg.ios.emulator.DarwinSyscallHandler'):
            with patch('pyunidbg.ios.emulator.ObjCRuntime'):
                with patch('pyunidbg.ios.emulator.DyldEmulator'):
                    ios = iOSEmulator(mock_emulator_64)
                    ios.objc = MagicMock()
                    return ios

    def test_stub_NSStringFromClass_found(self, ios_emu):
        mock_cls = MagicMock()
        mock_cls.name = "MyClass"
        ios_emu.objc.get_class_by_address.return_value = mock_cls
        ios_emu.objc._create_nsstring.return_value = 0x1234
        
        result = ios_emu._stub_NSStringFromClass(0x5000)
        assert result == 0x1234

    def test_stub_NSStringFromClass_not_found(self, ios_emu):
        ios_emu.objc.get_class_by_address.return_value = None
        result = ios_emu._stub_NSStringFromClass(0x5000)
        assert result == 0

    def test_stub_objc_msgSend(self, ios_emu):
        ios_emu.objc.msg_send.return_value = 99
        result = ios_emu._stub_objc_msgSend(0x1000, 0x2000, 1, 2)
        assert result == 99

    def test_stub_objc_getClass(self, ios_emu):
        ios_emu.emulator.memory.read_string.return_value = "NSString"
        mock_cls = MagicMock()
        mock_cls.address = 0x6000
        ios_emu.objc.get_class.return_value = mock_cls
        
        result = ios_emu._stub_objc_getClass(0x1000)
        assert result == 0x6000

    def test_stub_objc_getClass_not_found(self, ios_emu):
        ios_emu.emulator.memory.read_string.return_value = "Unknown"
        ios_emu.objc.get_class.return_value = None
        
        result = ios_emu._stub_objc_getClass(0x1000)
        assert result == 0

    def test_stub_objc_alloc(self, ios_emu):
        mock_cls = MagicMock()
        mock_obj = MagicMock()
        mock_obj.address = 0x7000
        ios_emu.objc.get_class_by_address.return_value = mock_cls
        ios_emu.objc.alloc_object.return_value = mock_obj
        
        result = ios_emu._stub_objc_alloc(0x5000)
        assert result == 0x7000

    def test_stub_objc_alloc_not_found(self, ios_emu):
        ios_emu.objc.get_class_by_address.return_value = None
        result = ios_emu._stub_objc_alloc(0x5000)
        assert result == 0

    def test_stub_sel_registerName(self, ios_emu):
        ios_emu.emulator.memory.read_string.return_value = "doSomething:"
        mock_sel = MagicMock()
        mock_sel.address = 0x8000
        ios_emu.objc.get_selector.return_value = mock_sel
        
        result = ios_emu._stub_sel_registerName(0x1000)
        assert result == 0x8000

    def test_stub_sel_getName(self, ios_emu):
        mock_sel = MagicMock()
        mock_sel.name = "doSomething:"
        ios_emu.objc.get_selector_by_address.return_value = mock_sel
        ios_emu.emulator.memory.alloc.return_value = 0x9000
        
        result = ios_emu._stub_sel_getName(0x1000)
        assert result == 0x9000

    def test_stub_sel_getName_not_found(self, ios_emu):
        ios_emu.objc.get_selector_by_address.return_value = None
        result = ios_emu._stub_sel_getName(0x1000)
        assert result == 0

    def test_stub_class_getName(self, ios_emu):
        mock_cls = MagicMock()
        mock_cls.name = "NSString"
        ios_emu.objc.get_class_by_address.return_value = mock_cls
        ios_emu.emulator.memory.alloc.return_value = 0xA000
        
        result = ios_emu._stub_class_getName(0x1000)
        assert result == 0xA000

    def test_stub_class_getName_not_found(self, ios_emu):
        ios_emu.objc.get_class_by_address.return_value = None
        result = ios_emu._stub_class_getName(0x1000)
        assert result == 0


class TestCreateiOSEmulator:
    """Tests for create_ios_emulator utility."""
    
    def test_function_exists(self):
        from pyunidbg.ios.emulator import create_ios_emulator
        assert callable(create_ios_emulator)
