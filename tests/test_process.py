"""
Tests for process module - Frida-style process operations.
"""
import pytest
from unittest.mock import MagicMock, patch

from pyunidbg.scripting.process import (
    Platform,
    Arch,
    ThreadContext,
    ThreadInfo,
    Process,
    _TLS,
    Thread,
)
from pyunidbg.scripting.native_pointer import NativePointer
from pyunidbg.scripting.memory import MemoryProtection


class TestPlatformEnum:
    """Tests for Platform enum."""
    
    def test_linux(self):
        """Test LINUX platform."""
        assert Platform.LINUX.value == "linux"
    
    def test_android(self):
        """Test ANDROID platform."""
        assert Platform.ANDROID.value == "android"
    
    def test_windows(self):
        """Test WINDOWS platform."""
        assert Platform.WINDOWS.value == "windows"
    
    def test_darwin(self):
        """Test DARWIN platform."""
        assert Platform.DARWIN.value == "darwin"
    
    def test_ios(self):
        """Test IOS platform."""
        assert Platform.IOS.value == "ios"
    
    def test_qnx(self):
        """Test QNX platform."""
        assert Platform.QNX.value == "qnx"
    
    def test_freebsd(self):
        """Test FREEBSD platform."""
        assert Platform.FREEBSD.value == "freebsd"
    
    def test_all_platforms(self):
        """Test all platforms are defined."""
        platforms = list(Platform)
        assert len(platforms) == 7


class TestArchEnum:
    """Tests for Arch enum."""
    
    def test_arm(self):
        """Test ARM arch."""
        assert Arch.ARM.value == "arm"
    
    def test_arm64(self):
        """Test ARM64 arch."""
        assert Arch.ARM64.value == "arm64"
    
    def test_x86(self):
        """Test X86 arch."""
        assert Arch.X86.value == "ia32"
    
    def test_x64(self):
        """Test X64 arch."""
        assert Arch.X64.value == "x64"
    
    def test_mips(self):
        """Test MIPS arch."""
        assert Arch.MIPS.value == "mips"
    
    def test_all_archs(self):
        """Test all archs are defined."""
        archs = list(Arch)
        assert len(archs) == 5


class TestThreadContext:
    """Tests for ThreadContext dataclass."""
    
    def test_creation(self):
        """Test ThreadContext creation."""
        ctx = ThreadContext(_registers={'x0': 100, 'x1': 200})
        assert ctx._registers == {'x0': 100, 'x1': 200}
    
    def test_getattr_register(self):
        """Test getting register by name."""
        ctx = ThreadContext(_registers={'x0': 100, 'x1': 200})
        assert ctx.x0 == 100
        assert ctx.x1 == 200
    
    def test_getattr_missing_register(self):
        """Test getting missing register returns 0."""
        ctx = ThreadContext(_registers={})
        assert ctx.x5 == 0
    
    def test_getattr_private_raises(self):
        """Test getting private attribute raises."""
        ctx = ThreadContext(_registers={})
        with pytest.raises(AttributeError):
            _ = ctx._private
    
    def test_setattr_register(self):
        """Test setting register by name."""
        ctx = ThreadContext(_registers={})
        ctx.x0 = 500
        assert ctx._registers['x0'] == 500
    
    def test_setattr_with_emulator(self):
        """Test setting register with emulator."""
        mock_emu = MagicMock()
        ctx = ThreadContext(_registers={}, _emulator=mock_emu)
        ctx.x0 = 500
        
        assert ctx._registers['x0'] == 500
        mock_emu.reg_write.assert_called_once_with('x0', 500)
    
    def test_setattr_with_emulator_error(self):
        """Test setting register with emulator error."""
        mock_emu = MagicMock()
        mock_emu.reg_write.side_effect = Exception("Write failed")
        ctx = ThreadContext(_registers={}, _emulator=mock_emu)
        
        ctx.x0 = 500  # Should not raise
        assert ctx._registers['x0'] == 500


class TestThreadInfo:
    """Tests for ThreadInfo dataclass."""
    
    def test_creation(self):
        """Test ThreadInfo creation."""
        info = ThreadInfo(id=1, name="main", state="running")
        assert info.id == 1
        assert info.name == "main"
        assert info.state == "running"
        assert info.context is None
    
    def test_creation_with_context(self):
        """Test ThreadInfo with context."""
        ctx = ThreadContext(_registers={'x0': 100})
        info = ThreadInfo(id=1, name="main", state="stopped", context=ctx)
        assert info.context == ctx
    
    def test_different_states(self):
        """Test different thread states."""
        for state in ['running', 'waiting', 'stopped', 'sleeping']:
            info = ThreadInfo(id=1, name="test", state=state)
            assert info.state == state


class TestProcessClass:
    """Tests for Process class."""
    
    def setup_method(self):
        """Reset Process state before each test."""
        Process._emulator = None
        Process._platform = Platform.ANDROID
        Process._arch = Arch.ARM64
    
    def test_set_emulator_64bit(self):
        """Test set_emulator with 64-bit emulator."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        Process.set_emulator(mock_emu)
        
        assert Process._emulator == mock_emu
        assert Process._arch == Arch.ARM64
    
    def test_set_emulator_32bit(self):
        """Test set_emulator with 32-bit emulator."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = False
        Process.set_emulator(mock_emu)
        
        assert Process._arch == Arch.ARM
    
    def test_set_emulator_android_platform(self):
        """Test set_emulator detects Android platform."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        mock_emu.platform = "Android"
        Process.set_emulator(mock_emu)
        
        assert Process._platform == Platform.ANDROID
    
    def test_set_emulator_linux_platform(self):
        """Test set_emulator detects Linux platform."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        mock_emu.platform = "Linux"
        Process.set_emulator(mock_emu)
        
        assert Process._platform == Platform.LINUX
    
    def test_set_emulator_ios_platform(self):
        """Test set_emulator detects iOS platform."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        mock_emu.platform = "iOS"
        Process.set_emulator(mock_emu)
        
        assert Process._platform == Platform.IOS
    
    def test_get_emu_without_set(self):
        """Test _get_emu without set raises error."""
        with pytest.raises(RuntimeError, match="set_emulator.*must be called"):
            Process._get_emu()
    
    def test_get_emu_with_set(self):
        """Test _get_emu with emulator set."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        Process.set_emulator(mock_emu)
        
        assert Process._get_emu() == mock_emu


class TestProcessProperties:
    """Tests for Process properties."""
    
    def setup_method(self):
        """Reset Process state."""
        Process._emulator = None
        Process._platform = Platform.ANDROID
        Process._arch = Arch.ARM64
    
    def test_get_id(self):
        """Test get_id returns 1."""
        assert Process.get_id() == 1
    
    def test_get_platform(self):
        """Test get_platform."""
        Process._platform = Platform.LINUX
        assert Process.get_platform() == "linux"
    
    def test_get_arch(self):
        """Test get_arch."""
        Process._arch = Arch.ARM
        assert Process.get_arch() == "arm"
    
    def test_get_pointer_size_64bit(self):
        """Test get_pointerSize for 64-bit."""
        Process._arch = Arch.ARM64
        assert Process.get_pointerSize() == 8
    
    def test_get_pointer_size_32bit(self):
        """Test get_pointerSize for 32-bit."""
        Process._arch = Arch.ARM
        assert Process.get_pointerSize() == 4
    
    def test_get_page_size(self):
        """Test get_pageSize."""
        assert Process.get_pageSize() == 0x1000
    
    def test_get_code_signing_policy(self):
        """Test get_codeSigningPolicy."""
        assert Process.get_codeSigningPolicy() == "optional"
    
    def test_get_is_debugger_attached(self):
        """Test get_isDebuggerAttached."""
        assert Process.get_isDebuggerAttached() is True


class TestProcessThreadOperations:
    """Tests for Process thread operations."""
    
    def setup_method(self):
        """Reset Process state."""
        Process._emulator = None
        Process._platform = Platform.ANDROID
        Process._arch = Arch.ARM64
    
    def test_get_current_thread_id(self):
        """Test getCurrentThreadId."""
        assert Process.getCurrentThreadId() == 1
    
    def test_enumerate_threads(self):
        """Test enumerateThreads."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        Process.set_emulator(mock_emu)
        
        threads = Process.enumerateThreads()
        
        assert len(threads) == 1
        assert threads[0].id == 1
        assert threads[0].name == "main"
        assert threads[0].state == "running"
        assert threads[0].context is not None
    
    def test_find_thread_by_id_found(self):
        """Test findThreadById when thread exists."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        Process.set_emulator(mock_emu)
        
        thread = Process.findThreadById(1)
        
        assert thread is not None
        assert thread.id == 1
    
    def test_find_thread_by_id_not_found(self):
        """Test findThreadById when thread doesn't exist."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        Process.set_emulator(mock_emu)
        
        thread = Process.findThreadById(999)
        
        assert thread is None


class TestProcessMemoryOperations:
    """Tests for Process memory operations."""
    
    def setup_method(self):
        """Reset Process state."""
        Process._emulator = None
        Process._platform = Platform.ANDROID
        Process._arch = Arch.ARM64
    
    def test_enumerate_ranges_with_string_protection(self):
        """Test enumerateRanges with string protection."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        mock_uc = MagicMock()
        # UC_PROT_READ=1, UC_PROT_WRITE=2, UC_PROT_EXEC=4
        mock_uc.mem_regions.return_value = [
            (0x1000, 0x1FFF, 5),  # r-x
            (0x2000, 0x2FFF, 3),  # rw-
        ]
        mock_emu.uc = mock_uc
        Process.set_emulator(mock_emu)
        
        ranges = Process.enumerateRanges('r--')  # Just read
        
        # Both regions have read
        assert len(ranges) == 2
    
    def test_enumerate_ranges_with_protection_object(self):
        """Test enumerateRanges with MemoryProtection."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        mock_uc = MagicMock()
        mock_uc.mem_regions.return_value = [
            (0x1000, 0x1FFF, 5),  # r-x
        ]
        mock_emu.uc = mock_uc
        Process.set_emulator(mock_emu)
        
        ranges = Process.enumerateRanges(MemoryProtection.READ)
        
        assert len(ranges) == 1
    
    def test_enumerate_ranges_empty(self):
        """Test enumerateRanges with no regions."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        mock_uc = MagicMock()
        mock_uc.mem_regions.return_value = []
        mock_emu.uc = mock_uc
        Process.set_emulator(mock_emu)
        
        ranges = Process.enumerateRanges('r-x')
        
        assert ranges == []
    
    def test_enumerate_malloc_ranges(self):
        """Test enumerateMallocRanges returns empty."""
        assert Process.enumerateMallocRanges() == []
    
    def test_get_range_by_address_found(self):
        """Test getRangeByAddress when address in range."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        mock_uc = MagicMock()
        mock_uc.mem_regions.return_value = [
            (0x1000, 0x1FFF, 7),  # rwx
        ]
        mock_emu.uc = mock_uc
        Process.set_emulator(mock_emu)
        
        range_ = Process.getRangeByAddress(0x1500)
        
        assert range_ is not None
        assert range_.base.address == 0x1000
    
    def test_get_range_by_address_pointer(self):
        """Test getRangeByAddress with NativePointer."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        mock_uc = MagicMock()
        mock_uc.mem_regions.return_value = [
            (0x1000, 0x1FFF, 7),
        ]
        mock_emu.uc = mock_uc
        Process.set_emulator(mock_emu)
        
        range_ = Process.getRangeByAddress(NativePointer(0x1500))
        
        assert range_ is not None
    
    def test_get_range_by_address_not_found(self):
        """Test getRangeByAddress when not in any range."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        mock_uc = MagicMock()
        mock_uc.mem_regions.return_value = [
            (0x1000, 0x1FFF, 7),
        ]
        mock_emu.uc = mock_uc
        Process.set_emulator(mock_emu)
        
        range_ = Process.getRangeByAddress(0x5000)
        
        assert range_ is None
    
    def test_set_exception_handler(self):
        """Test setExceptionHandler."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        mock_emu._exception_handler = None
        Process.set_emulator(mock_emu)
        
        callback = lambda e: None
        Process.setExceptionHandler(callback)
        
        assert mock_emu._exception_handler == callback


class TestProcessModuleOperations:
    """Tests for Process module operations."""
    
    def setup_method(self):
        """Reset state."""
        Process._emulator = None
        from pyunidbg.scripting.module import Module
        Module._emulator = None
        Module._modules_cache = []
    
    def test_enumerate_modules(self):
        """Test enumerateModules delegates to Module."""
        from pyunidbg.scripting.module import Module
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        mock_emu.libraries = {}
        Module.set_emulator(mock_emu)
        
        result = Process.enumerateModules()
        
        assert result == []
    
    def test_find_module_by_name(self):
        """Test findModuleByName delegates to Module."""
        from pyunidbg.scripting.module import Module
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        mock_emu.libraries = {}
        Module.set_emulator(mock_emu)
        
        result = Process.findModuleByName("libc.so")
        
        assert result is None
    
    def test_find_module_by_address(self):
        """Test findModuleByAddress delegates to Module."""
        from pyunidbg.scripting.module import Module
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        mock_emu.libraries = {}
        Module.set_emulator(mock_emu)
        
        result = Process.findModuleByAddress(0x1000)
        
        assert result is None
    
    def test_get_module_by_name(self):
        """Test getModuleByName is alias for findModuleByName."""
        from pyunidbg.scripting.module import Module
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        mock_emu.libraries = {}
        Module.set_emulator(mock_emu)
        
        result = Process.getModuleByName("test.so")
        
        assert result is None
    
    def test_get_module_by_address(self):
        """Test getModuleByAddress is alias for findModuleByAddress."""
        from pyunidbg.scripting.module import Module
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        mock_emu.libraries = {}
        Module.set_emulator(mock_emu)
        
        result = Process.getModuleByAddress(0x1000)
        
        assert result is None


class TestTLS:
    """Tests for _TLS class."""
    
    def setup_method(self):
        """Reset TLS data."""
        _TLS._data = {}
    
    def test_setitem(self):
        """Test setting TLS item."""
        tls = _TLS()
        tls['key1'] = 'value1'
        assert tls._data['key1'] == 'value1'
    
    def test_getitem_exists(self):
        """Test getting existing TLS item."""
        tls = _TLS()
        tls['key1'] = 'value1'
        assert tls['key1'] == 'value1'
    
    def test_getitem_not_exists(self):
        """Test getting non-existing TLS item."""
        tls = _TLS()
        assert tls['nonexistent'] is None
    
    def test_multiple_items(self):
        """Test multiple TLS items."""
        tls = _TLS()
        tls['key1'] = 'value1'
        tls['key2'] = 'value2'
        tls['key3'] = 123
        
        assert tls['key1'] == 'value1'
        assert tls['key2'] == 'value2'
        assert tls['key3'] == 123


class TestThread:
    """Tests for Thread global."""
    
    def test_backtrace_exists(self):
        """Test Thread has backtrace attribute."""
        assert hasattr(Thread, 'backtrace')
    
    def test_sleep_exists(self):
        """Test Thread has sleep attribute."""
        assert hasattr(Thread, 'sleep')


class TestProcessIntegration:
    """Integration tests for Process."""
    
    def setup_method(self):
        """Reset Process state."""
        Process._emulator = None
        Process._platform = Platform.ANDROID
        Process._arch = Arch.ARM64
    
    def test_full_workflow(self):
        """Test complete process workflow."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        mock_emu.platform = "Android"
        mock_uc = MagicMock()
        mock_uc.mem_regions.return_value = [
            (0x1000, 0x1FFF, 5),  # r-x
            (0x2000, 0x2FFF, 3),  # rw-
        ]
        mock_emu.uc = mock_uc
        
        # Set up
        Process.set_emulator(mock_emu)
        
        # Check properties
        assert Process.get_platform() == "android"
        assert Process.get_arch() == "arm64"
        assert Process.get_pointerSize() == 8
        
        # Enumerate threads
        threads = Process.enumerateThreads()
        assert len(threads) == 1
        
        # Enumerate ranges
        ranges = Process.enumerateRanges('r--')
        assert len(ranges) == 2
