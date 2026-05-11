"""
Tests for pyunidbg/ios/objc.py - Objective-C runtime bridge for iOS emulation.
"""

import pytest
from unittest.mock import Mock, MagicMock, patch

from pyunidbg.ios.objc import (
    TypeEncoding,
    ObjCIvar,
    ObjCMethod,
    ObjCProperty,
    ObjCProtocol,
    ObjCClass,
    ObjCObject,
    ObjCSelector,
    ObjCBlock,
    ObjCRuntime,
)


# ============================================================================
# Tests for TypeEncoding
# ============================================================================

class TestTypeEncoding:
    """Tests for TypeEncoding constants."""
    
    def test_type_encoding_char(self):
        """Test CHAR encoding."""
        assert TypeEncoding.CHAR == 'c'
    
    def test_type_encoding_int(self):
        """Test INT encoding."""
        assert TypeEncoding.INT == 'i'
    
    def test_type_encoding_short(self):
        """Test SHORT encoding."""
        assert TypeEncoding.SHORT == 's'
    
    def test_type_encoding_long(self):
        """Test LONG encoding."""
        assert TypeEncoding.LONG == 'l'
    
    def test_type_encoding_long_long(self):
        """Test LONG_LONG encoding."""
        assert TypeEncoding.LONG_LONG == 'q'
    
    def test_type_encoding_unsigned_char(self):
        """Test UNSIGNED_CHAR encoding."""
        assert TypeEncoding.UNSIGNED_CHAR == 'C'
    
    def test_type_encoding_unsigned_int(self):
        """Test UNSIGNED_INT encoding."""
        assert TypeEncoding.UNSIGNED_INT == 'I'
    
    def test_type_encoding_unsigned_short(self):
        """Test UNSIGNED_SHORT encoding."""
        assert TypeEncoding.UNSIGNED_SHORT == 'S'
    
    def test_type_encoding_unsigned_long(self):
        """Test UNSIGNED_LONG encoding."""
        assert TypeEncoding.UNSIGNED_LONG == 'L'
    
    def test_type_encoding_unsigned_long_long(self):
        """Test UNSIGNED_LONG_LONG encoding."""
        assert TypeEncoding.UNSIGNED_LONG_LONG == 'Q'
    
    def test_type_encoding_float(self):
        """Test FLOAT encoding."""
        assert TypeEncoding.FLOAT == 'f'
    
    def test_type_encoding_double(self):
        """Test DOUBLE encoding."""
        assert TypeEncoding.DOUBLE == 'd'
    
    def test_type_encoding_bool(self):
        """Test BOOL encoding."""
        assert TypeEncoding.BOOL == 'B'
    
    def test_type_encoding_void(self):
        """Test VOID encoding."""
        assert TypeEncoding.VOID == 'v'
    
    def test_type_encoding_object(self):
        """Test OBJECT encoding."""
        assert TypeEncoding.OBJECT == '@'
    
    def test_type_encoding_class(self):
        """Test CLASS encoding."""
        assert TypeEncoding.CLASS == '#'
    
    def test_type_encoding_selector(self):
        """Test SELECTOR encoding."""
        assert TypeEncoding.SELECTOR == ':'
    
    def test_type_encoding_pointer(self):
        """Test POINTER encoding."""
        assert TypeEncoding.POINTER == '^'


# ============================================================================
# Tests for ObjCIvar
# ============================================================================

class TestObjCIvar:
    """Tests for ObjCIvar dataclass."""
    
    def test_objc_ivar_creation(self):
        """Test creating ObjCIvar."""
        ivar = ObjCIvar(
            name='_value',
            type_encoding='@',
            offset=8,
            size=8
        )
        assert ivar.name == '_value'
        assert ivar.type_encoding == '@'
        assert ivar.offset == 8
        assert ivar.size == 8
    
    def test_objc_ivar_int_type(self):
        """Test ObjCIvar with int type."""
        ivar = ObjCIvar(
            name='_count',
            type_encoding='i',
            offset=16,
            size=4
        )
        assert ivar.type_encoding == 'i'
        assert ivar.size == 4


# ============================================================================
# Tests for ObjCMethod
# ============================================================================

class TestObjCMethod:
    """Tests for ObjCMethod dataclass."""
    
    def test_objc_method_creation(self):
        """Test creating ObjCMethod."""
        method = ObjCMethod(
            name='init',
            type_encoding='@@:',
            implementation=0x1000
        )
        assert method.name == 'init'
        assert method.type_encoding == '@@:'
        assert method.implementation == 0x1000
        assert method.python_impl is None
    
    def test_objc_method_with_python_impl(self):
        """Test ObjCMethod with Python implementation."""
        def my_impl(obj):
            return 42
        
        method = ObjCMethod(
            name='customMethod',
            type_encoding='i@:',
            implementation=0,
            python_impl=my_impl
        )
        assert method.python_impl is my_impl
    
    def test_objc_method_with_args(self):
        """Test ObjCMethod with arguments."""
        method = ObjCMethod(
            name='setObject:forKey:',
            type_encoding='v@:@@',
            implementation=0x2000
        )
        assert method.name == 'setObject:forKey:'


# ============================================================================
# Tests for ObjCProperty
# ============================================================================

class TestObjCProperty:
    """Tests for ObjCProperty dataclass."""
    
    def test_objc_property_creation(self):
        """Test creating ObjCProperty."""
        prop = ObjCProperty(
            name='value',
            attributes='T@,N,V_value'
        )
        assert prop.name == 'value'
        assert prop.attributes == 'T@,N,V_value'
        assert prop.getter is None
        assert prop.setter is None
    
    def test_objc_property_with_getter_setter(self):
        """Test ObjCProperty with custom getter/setter."""
        prop = ObjCProperty(
            name='count',
            attributes='Ti,N',
            getter='getCount',
            setter='setCount:'
        )
        assert prop.getter == 'getCount'
        assert prop.setter == 'setCount:'


# ============================================================================
# Tests for ObjCProtocol
# ============================================================================

class TestObjCProtocol:
    """Tests for ObjCProtocol dataclass."""
    
    def test_objc_protocol_creation(self):
        """Test creating ObjCProtocol."""
        protocol = ObjCProtocol(name='NSCopying')
        assert protocol.name == 'NSCopying'
        assert isinstance(protocol.methods, dict)
        assert isinstance(protocol.class_methods, dict)
        assert isinstance(protocol.properties, dict)
    
    def test_objc_protocol_with_methods(self):
        """Test ObjCProtocol with methods."""
        copy_method = ObjCMethod(
            name='copyWithZone:',
            type_encoding='@@:^v',
            implementation=0
        )
        protocol = ObjCProtocol(
            name='NSCopying',
            methods={'copyWithZone:': copy_method}
        )
        assert 'copyWithZone:' in protocol.methods


# ============================================================================
# Tests for ObjCClass
# ============================================================================

class TestObjCClass:
    """Tests for ObjCClass dataclass."""
    
    def test_objc_class_creation(self):
        """Test creating ObjCClass."""
        cls = ObjCClass(name='MyClass')
        assert cls.name == 'MyClass'
        assert cls.superclass is None
        assert cls.instance_size == 8
        assert cls.address == 0
    
    def test_objc_class_with_superclass(self):
        """Test ObjCClass with superclass."""
        nsobject = ObjCClass(name='NSObject')
        my_class = ObjCClass(
            name='MyClass',
            superclass=nsobject
        )
        assert my_class.superclass is nsobject
    
    def test_objc_class_get_method(self):
        """Test getting method from class."""
        method = ObjCMethod(name='doSomething', type_encoding='v@:', implementation=0)
        cls = ObjCClass(
            name='MyClass',
            methods={'doSomething': method}
        )
        result = cls.get_method('doSomething')
        assert result is method
    
    def test_objc_class_get_method_not_found(self):
        """Test getting non-existent method."""
        cls = ObjCClass(name='MyClass')
        result = cls.get_method('unknownMethod')
        assert result is None
    
    def test_objc_class_get_method_from_superclass(self):
        """Test getting method from superclass chain."""
        method = ObjCMethod(name='init', type_encoding='@@:', implementation=0)
        nsobject = ObjCClass(
            name='NSObject',
            methods={'init': method}
        )
        my_class = ObjCClass(
            name='MyClass',
            superclass=nsobject
        )
        result = my_class.get_method('init')
        assert result is method
    
    def test_objc_class_get_class_method(self):
        """Test getting class method."""
        method = ObjCMethod(name='alloc', type_encoding='@#:', implementation=0)
        cls = ObjCClass(
            name='MyClass',
            class_methods={'alloc': method}
        )
        result = cls.get_class_method('alloc')
        assert result is method
    
    def test_objc_class_get_class_method_from_superclass(self):
        """Test getting class method from superclass."""
        method = ObjCMethod(name='new', type_encoding='@#:', implementation=0)
        nsobject = ObjCClass(
            name='NSObject',
            class_methods={'new': method}
        )
        my_class = ObjCClass(
            name='MyClass',
            superclass=nsobject
        )
        result = my_class.get_class_method('new')
        assert result is method
    
    def test_objc_class_responds_to_true(self):
        """Test responds_to returns True for known selector."""
        method = ObjCMethod(name='test', type_encoding='v@:', implementation=0)
        cls = ObjCClass(name='MyClass', methods={'test': method})
        assert cls.responds_to('test') is True
    
    def test_objc_class_responds_to_false(self):
        """Test responds_to returns False for unknown selector."""
        cls = ObjCClass(name='MyClass')
        assert cls.responds_to('unknownSelector') is False


# ============================================================================
# Tests for ObjCObject
# ============================================================================

class TestObjCObject:
    """Tests for ObjCObject dataclass."""
    
    def test_objc_object_creation(self):
        """Test creating ObjCObject."""
        cls = ObjCClass(name='MyClass')
        obj = ObjCObject(isa=cls, address=0x1000)
        assert obj.isa is cls
        assert obj.address == 0x1000
        assert obj.retained is True
        assert obj.retain_count == 1
    
    def test_objc_object_get_ivar(self):
        """Test getting instance variable."""
        cls = ObjCClass(name='MyClass')
        obj = ObjCObject(
            isa=cls,
            address=0x1000,
            ivars={'_value': 42}
        )
        assert obj.get_ivar('_value') == 42
    
    def test_objc_object_get_ivar_not_found(self):
        """Test getting non-existent ivar."""
        cls = ObjCClass(name='MyClass')
        obj = ObjCObject(isa=cls, address=0x1000)
        assert obj.get_ivar('_missing') is None
    
    def test_objc_object_set_ivar(self):
        """Test setting instance variable."""
        cls = ObjCClass(name='MyClass')
        obj = ObjCObject(isa=cls, address=0x1000)
        obj.set_ivar('_name', 'test')
        assert obj.get_ivar('_name') == 'test'


# ============================================================================
# Tests for ObjCSelector
# ============================================================================

class TestObjCSelector:
    """Tests for ObjCSelector dataclass."""
    
    def test_objc_selector_creation(self):
        """Test creating ObjCSelector."""
        sel = ObjCSelector(name='init')
        assert sel.name == 'init'
        assert sel.address == 0
    
    def test_objc_selector_with_address(self):
        """Test ObjCSelector with address."""
        sel = ObjCSelector(name='dealloc', address=0x5000)
        assert sel.address == 0x5000


# ============================================================================
# Tests for ObjCBlock
# ============================================================================

class TestObjCBlock:
    """Tests for ObjCBlock dataclass."""
    
    def test_objc_block_creation(self):
        """Test creating ObjCBlock."""
        block = ObjCBlock(
            isa=0x100,
            flags=0x40000000,
            reserved=0,
            invoke=0x2000,
            descriptor=0x3000
        )
        assert block.isa == 0x100
        assert block.flags == 0x40000000
        assert block.invoke == 0x2000
    
    def test_objc_block_with_captured(self):
        """Test ObjCBlock with captured variables."""
        block = ObjCBlock(
            isa=0x100,
            flags=0,
            reserved=0,
            invoke=0x2000,
            descriptor=0x3000,
            captured={'x': 42, 'y': 'test'}
        )
        assert block.captured['x'] == 42
        assert block.captured['y'] == 'test'


# ============================================================================
# Tests for ObjCRuntime
# ============================================================================

class TestObjCRuntime:
    """Tests for ObjCRuntime class."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = Mock()
        emu.is_64bit = True
        emu.memory = Mock()
        emu.memory.alloc = Mock(return_value=0x50000)
        emu.memory.write = Mock()
        emu.memory.read_string = Mock(return_value='test')
        return emu
    
    def test_runtime_creation(self, mock_emulator):
        """Test creating ObjCRuntime."""
        runtime = ObjCRuntime(mock_emulator)
        assert runtime.emulator is mock_emulator
        assert isinstance(runtime.classes, dict)
        assert isinstance(runtime.objects, dict)
        assert isinstance(runtime.selectors, dict)
    
    def test_runtime_initializes_root_classes(self, mock_emulator):
        """Test runtime initializes root classes."""
        runtime = ObjCRuntime(mock_emulator)
        assert 'NSObject' in runtime.classes
        assert 'NSString' in runtime.classes
        assert 'NSArray' in runtime.classes
        assert 'NSDictionary' in runtime.classes
    
    def test_runtime_register_class(self, mock_emulator):
        """Test registering a new class."""
        runtime = ObjCRuntime(mock_emulator)
        cls = runtime.register_class('CustomClass')
        assert cls.name == 'CustomClass'
        assert 'CustomClass' in runtime.classes
    
    def test_runtime_register_class_with_superclass(self, mock_emulator):
        """Test registering class with superclass."""
        runtime = ObjCRuntime(mock_emulator)
        nsobject = runtime.get_class('NSObject')
        cls = runtime.register_class('CustomClass', superclass=nsobject)
        assert cls.superclass is nsobject
    
    def test_runtime_register_class_returns_existing(self, mock_emulator):
        """Test registering existing class returns it."""
        runtime = ObjCRuntime(mock_emulator)
        cls1 = runtime.register_class('TestClass')
        cls2 = runtime.register_class('TestClass')
        assert cls1 is cls2
    
    def test_runtime_get_class(self, mock_emulator):
        """Test getting class by name."""
        runtime = ObjCRuntime(mock_emulator)
        cls = runtime.get_class('NSObject')
        assert cls is not None
        assert cls.name == 'NSObject'
    
    def test_runtime_get_class_not_found(self, mock_emulator):
        """Test getting non-existent class."""
        runtime = ObjCRuntime(mock_emulator)
        result = runtime.get_class('UnknownClass')
        assert result is None
    
    def test_runtime_get_class_by_address(self, mock_emulator):
        """Test getting class by address."""
        runtime = ObjCRuntime(mock_emulator)
        nsobject = runtime.get_class('NSObject')
        result = runtime.get_class_by_address(nsobject.address)
        assert result is nsobject
    
    def test_runtime_get_selector(self, mock_emulator):
        """Test getting or creating selector."""
        runtime = ObjCRuntime(mock_emulator)
        sel = runtime.get_selector('customSelector')
        assert sel.name == 'customSelector'
        assert sel.address != 0
    
    def test_runtime_get_selector_cached(self, mock_emulator):
        """Test getting same selector returns cached."""
        runtime = ObjCRuntime(mock_emulator)
        sel1 = runtime.get_selector('testSel')
        sel2 = runtime.get_selector('testSel')
        assert sel1 is sel2
    
    def test_runtime_get_selector_by_address(self, mock_emulator):
        """Test getting selector by address."""
        runtime = ObjCRuntime(mock_emulator)
        sel = runtime.get_selector('testSelector')
        result = runtime.get_selector_by_address(sel.address)
        assert result is sel
    
    def test_runtime_alloc_object(self, mock_emulator):
        """Test allocating object."""
        runtime = ObjCRuntime(mock_emulator)
        cls = runtime.get_class('NSObject')
        obj = runtime.alloc_object(cls)
        assert obj.isa is cls
        assert obj.address != 0
        assert obj.retain_count == 1
    
    def test_runtime_alloc_object_registered(self, mock_emulator):
        """Test allocated object is registered."""
        runtime = ObjCRuntime(mock_emulator)
        cls = runtime.get_class('NSObject')
        obj = runtime.alloc_object(cls)
        assert obj.address in runtime.objects
    
    def test_runtime_get_object(self, mock_emulator):
        """Test getting object by address."""
        runtime = ObjCRuntime(mock_emulator)
        cls = runtime.get_class('NSObject')
        obj = runtime.alloc_object(cls)
        result = runtime.get_object(obj.address)
        assert result is obj
    
    def test_runtime_get_object_not_found(self, mock_emulator):
        """Test getting non-existent object."""
        runtime = ObjCRuntime(mock_emulator)
        result = runtime.get_object(0xDEAD)
        assert result is None
    
    def test_runtime_release_object(self, mock_emulator):
        """Test releasing object."""
        runtime = ObjCRuntime(mock_emulator)
        cls = runtime.get_class('NSObject')
        obj = runtime.alloc_object(cls)
        runtime.release_object(obj)
        assert obj.retain_count == 0
        assert obj.address not in runtime.objects


# ============================================================================
# Tests for msg_send
# ============================================================================

class TestMsgSend:
    """Tests for message sending."""
    
    @pytest.fixture
    def runtime(self):
        """Create runtime with mock emulator."""
        emu = Mock()
        emu.is_64bit = True
        emu.memory = Mock()
        emu.memory.alloc = Mock(return_value=0x50000)
        emu.memory.write = Mock()
        return ObjCRuntime(emu)
    
    def test_msg_send_instance_method(self, runtime):
        """Test sending message to instance."""
        nsobject = runtime.get_class('NSObject')
        obj = runtime.alloc_object(nsobject)
        
        result = runtime.msg_send(obj.address, 'retain')
        assert result == obj.address
        assert obj.retain_count == 2
    
    def test_msg_send_class_method(self, runtime):
        """Test sending class method."""
        nsobject = runtime.get_class('NSObject')
        
        result = runtime.msg_send(nsobject.address, 'alloc')
        assert result != 0
        assert result in runtime.objects
    
    def test_msg_send_with_selector_address(self, runtime):
        """Test msg_send with selector address."""
        nsobject = runtime.get_class('NSObject')
        obj = runtime.alloc_object(nsobject)
        
        sel = runtime.get_selector('retainCount')
        result = runtime.msg_send(obj.address, sel.address)
        assert result == 1
    
    def test_msg_send_unknown_selector(self, runtime):
        """Test msg_send with unknown selector."""
        nsobject = runtime.get_class('NSObject')
        obj = runtime.alloc_object(nsobject)
        
        result = runtime.msg_send(obj.address, 'unknownSelector')
        assert result == 0
    
    def test_msg_send_invalid_receiver(self, runtime):
        """Test msg_send with invalid receiver."""
        result = runtime.msg_send(0xDEADBEEF, 'init')
        assert result == 0
    
    def test_msg_send_unknown_selector_address(self, runtime):
        """Test msg_send with unknown selector address."""
        nsobject = runtime.get_class('NSObject')
        obj = runtime.alloc_object(nsobject)
        
        result = runtime.msg_send(obj.address, 0xFFFFFFFF)
        assert result == 0


# ============================================================================
# Tests for NSObject Methods
# ============================================================================

class TestNSObjectMethods:
    """Tests for NSObject method implementations."""
    
    @pytest.fixture
    def runtime(self):
        """Create runtime with mock emulator."""
        emu = Mock()
        emu.is_64bit = True
        emu.memory = Mock()
        emu.memory.alloc = Mock(return_value=0x50000)
        emu.memory.write = Mock()
        return ObjCRuntime(emu)
    
    def test_nsobject_alloc(self, runtime):
        """Test [NSObject alloc]."""
        nsobject = runtime.get_class('NSObject')
        result = runtime.msg_send(nsobject.address, 'alloc')
        assert result != 0
    
    def test_nsobject_new(self, runtime):
        """Test [NSObject new]."""
        nsobject = runtime.get_class('NSObject')
        result = runtime.msg_send(nsobject.address, 'new')
        assert result != 0
    
    def test_nsobject_init(self, runtime):
        """Test [obj init]."""
        nsobject = runtime.get_class('NSObject')
        obj = runtime.alloc_object(nsobject)
        result = runtime.msg_send(obj.address, 'init')
        assert result == obj.address
    
    def test_nsobject_retain(self, runtime):
        """Test [obj retain]."""
        nsobject = runtime.get_class('NSObject')
        obj = runtime.alloc_object(nsobject)
        assert obj.retain_count == 1
        
        runtime.msg_send(obj.address, 'retain')
        assert obj.retain_count == 2
    
    def test_nsobject_release(self, runtime):
        """Test [obj release]."""
        nsobject = runtime.get_class('NSObject')
        obj = runtime.alloc_object(nsobject)
        obj.retain_count = 2
        
        runtime.msg_send(obj.address, 'release')
        assert obj.retain_count == 1
    
    def test_nsobject_retain_count(self, runtime):
        """Test [obj retainCount]."""
        nsobject = runtime.get_class('NSObject')
        obj = runtime.alloc_object(nsobject)
        obj.retain_count = 5
        
        result = runtime.msg_send(obj.address, 'retainCount')
        assert result == 5
    
    def test_nsobject_class(self, runtime):
        """Test [obj class]."""
        nsobject = runtime.get_class('NSObject')
        obj = runtime.alloc_object(nsobject)
        
        result = runtime.msg_send(obj.address, 'class')
        assert result == nsobject.address
    
    def test_nsobject_superclass(self, runtime):
        """Test [obj superclass]."""
        runtime.register_class('TestClass', superclass=runtime.get_class('NSObject'))
        test_class = runtime.get_class('TestClass')
        obj = runtime.alloc_object(test_class)
        
        result = runtime.msg_send(obj.address, 'superclass')
        nsobject = runtime.get_class('NSObject')
        assert result == nsobject.address
    
    def test_nsobject_hash(self, runtime):
        """Test [obj hash]."""
        nsobject = runtime.get_class('NSObject')
        obj = runtime.alloc_object(nsobject)
        
        result = runtime.msg_send(obj.address, 'hash')
        assert result == obj.address
    
    def test_nsobject_is_equal_true(self, runtime):
        """Test [obj isEqual:] returns true for same object."""
        nsobject = runtime.get_class('NSObject')
        obj = runtime.alloc_object(nsobject)
        
        result = runtime.msg_send(obj.address, 'isEqual:', obj.address)
        assert result == 1
    
    def test_nsobject_is_equal_false(self, runtime):
        """Test [obj isEqual:] returns false for different object."""
        nsobject = runtime.get_class('NSObject')
        obj1 = runtime.alloc_object(nsobject)
        obj2 = runtime.alloc_object(nsobject)
        
        result = runtime.msg_send(obj1.address, 'isEqual:', obj2.address)
        assert result == 0
    
    def test_nsobject_is_kind_of_class_true(self, runtime):
        """Test [obj isKindOfClass:] returns true for same class."""
        nsobject = runtime.get_class('NSObject')
        obj = runtime.alloc_object(nsobject)
        
        result = runtime.msg_send(obj.address, 'isKindOfClass:', nsobject.address)
        assert result == 1
    
    def test_nsobject_is_kind_of_class_superclass(self, runtime):
        """Test [obj isKindOfClass:] returns true for superclass."""
        nsobject = runtime.get_class('NSObject')
        nsstring = runtime.get_class('NSString')
        obj = runtime.alloc_object(nsstring)
        
        result = runtime.msg_send(obj.address, 'isKindOfClass:', nsobject.address)
        assert result == 1
    
    def test_nsobject_is_member_of_class_true(self, runtime):
        """Test [obj isMemberOfClass:] returns true for exact class."""
        nsobject = runtime.get_class('NSObject')
        obj = runtime.alloc_object(nsobject)
        
        result = runtime.msg_send(obj.address, 'isMemberOfClass:', nsobject.address)
        assert result == 1
    
    def test_nsobject_is_member_of_class_false(self, runtime):
        """Test [obj isMemberOfClass:] returns false for superclass."""
        nsobject = runtime.get_class('NSObject')
        nsstring = runtime.get_class('NSString')
        obj = runtime.alloc_object(nsstring)
        
        result = runtime.msg_send(obj.address, 'isMemberOfClass:', nsobject.address)
        assert result == 0


# ============================================================================
# Tests for NSString Methods
# ============================================================================

class TestNSStringMethods:
    """Tests for NSString method implementations."""
    
    @pytest.fixture
    def runtime(self):
        """Create runtime with mock emulator."""
        emu = Mock()
        emu.is_64bit = True
        emu.memory = Mock()
        emu.memory.alloc = Mock(return_value=0x50000)
        emu.memory.write = Mock()
        emu.memory.read_string = Mock(return_value='test')
        return ObjCRuntime(emu)
    
    def test_nsstring_length(self, runtime):
        """Test [str length]."""
        nsstring = runtime.get_class('NSString')
        obj = runtime.alloc_object(nsstring)
        obj.set_ivar('_value', 'hello')
        
        result = runtime.msg_send(obj.address, 'length')
        assert result == 5
    
    def test_nsstring_length_empty(self, runtime):
        """Test [str length] for empty string."""
        nsstring = runtime.get_class('NSString')
        obj = runtime.alloc_object(nsstring)
        obj.set_ivar('_value', '')
        
        result = runtime.msg_send(obj.address, 'length')
        assert result == 0
    
    def test_nsstring_utf8string(self, runtime):
        """Test [str UTF8String]."""
        nsstring = runtime.get_class('NSString')
        obj = runtime.alloc_object(nsstring)
        obj.set_ivar('_value', 'test')
        
        result = runtime.msg_send(obj.address, 'UTF8String')
        assert result != 0
        runtime.emulator.memory.write.assert_called()
    
    def test_nsstring_is_equal_to_string_true(self, runtime):
        """Test [str isEqualToString:] returns true."""
        nsstring = runtime.get_class('NSString')
        obj1 = runtime.alloc_object(nsstring)
        obj1.set_ivar('_value', 'test')
        obj2 = runtime.alloc_object(nsstring)
        obj2.set_ivar('_value', 'test')
        
        result = runtime.msg_send(obj1.address, 'isEqualToString:', obj2.address)
        assert result == 1
    
    def test_nsstring_is_equal_to_string_false(self, runtime):
        """Test [str isEqualToString:] returns false."""
        nsstring = runtime.get_class('NSString')
        obj1 = runtime.alloc_object(nsstring)
        obj1.set_ivar('_value', 'hello')
        obj2 = runtime.alloc_object(nsstring)
        obj2.set_ivar('_value', 'world')
        
        result = runtime.msg_send(obj1.address, 'isEqualToString:', obj2.address)
        assert result == 0


# ============================================================================
# Tests for NSArray Methods
# ============================================================================

class TestNSArrayMethods:
    """Tests for NSArray method implementations."""
    
    @pytest.fixture
    def runtime(self):
        """Create runtime with mock emulator."""
        emu = Mock()
        emu.is_64bit = True
        emu.memory = Mock()
        emu.memory.alloc = Mock(return_value=0x50000)
        emu.memory.write = Mock()
        return ObjCRuntime(emu)
    
    def test_nsarray_count(self, runtime):
        """Test [array count]."""
        nsarray = runtime.get_class('NSArray')
        obj = runtime.alloc_object(nsarray)
        obj.set_ivar('_items', [1, 2, 3])
        
        result = runtime.msg_send(obj.address, 'count')
        assert result == 3
    
    def test_nsarray_count_empty(self, runtime):
        """Test [array count] for empty array."""
        nsarray = runtime.get_class('NSArray')
        obj = runtime.alloc_object(nsarray)
        
        result = runtime.msg_send(obj.address, 'count')
        assert result == 0
    
    def test_nsarray_object_at_index(self, runtime):
        """Test [array objectAtIndex:]."""
        nsarray = runtime.get_class('NSArray')
        obj = runtime.alloc_object(nsarray)
        obj.set_ivar('_items', [100, 200, 300])
        
        result = runtime.msg_send(obj.address, 'objectAtIndex:', 1)
        assert result == 200
    
    def test_nsarray_object_at_index_out_of_bounds(self, runtime):
        """Test [array objectAtIndex:] out of bounds."""
        nsarray = runtime.get_class('NSArray')
        obj = runtime.alloc_object(nsarray)
        obj.set_ivar('_items', [100])
        
        result = runtime.msg_send(obj.address, 'objectAtIndex:', 10)
        assert result == 0


# ============================================================================
# Tests for NSNumber Methods
# ============================================================================

class TestNSNumberMethods:
    """Tests for NSNumber method implementations."""
    
    @pytest.fixture
    def runtime(self):
        """Create runtime with mock emulator."""
        emu = Mock()
        emu.is_64bit = True
        emu.memory = Mock()
        emu.memory.alloc = Mock(return_value=0x50000)
        emu.memory.write = Mock()
        return ObjCRuntime(emu)
    
    def test_nsnumber_int_value(self, runtime):
        """Test [num intValue]."""
        nsnumber = runtime.get_class('NSNumber')
        obj = runtime.alloc_object(nsnumber)
        obj.set_ivar('_value', 42)
        
        result = runtime.msg_send(obj.address, 'intValue')
        assert result == 42
    
    def test_nsnumber_bool_value_true(self, runtime):
        """Test [num boolValue] returns true."""
        nsnumber = runtime.get_class('NSNumber')
        obj = runtime.alloc_object(nsnumber)
        obj.set_ivar('_value', 1)
        
        result = runtime.msg_send(obj.address, 'boolValue')
        assert result == 1
    
    def test_nsnumber_bool_value_false(self, runtime):
        """Test [num boolValue] returns false."""
        nsnumber = runtime.get_class('NSNumber')
        obj = runtime.alloc_object(nsnumber)
        obj.set_ivar('_value', 0)
        
        result = runtime.msg_send(obj.address, 'boolValue')
        assert result == 0
    
    def test_nsnumber_number_with_int(self, runtime):
        """Test [NSNumber numberWithInt:]."""
        nsnumber = runtime.get_class('NSNumber')
        result = runtime.msg_send(nsnumber.address, 'numberWithInt:', 123)
        
        obj = runtime.get_object(result)
        assert obj is not None
        assert obj.get_ivar('_value') == 123
    
    def test_nsnumber_number_with_bool(self, runtime):
        """Test [NSNumber numberWithBool:]."""
        nsnumber = runtime.get_class('NSNumber')
        result = runtime.msg_send(nsnumber.address, 'numberWithBool:', 1)
        
        obj = runtime.get_object(result)
        assert obj is not None
        assert obj.get_ivar('_value') is True


# ============================================================================
# Tests for NSData Methods
# ============================================================================

class TestNSDataMethods:
    """Tests for NSData method implementations."""
    
    @pytest.fixture
    def runtime(self):
        """Create runtime with mock emulator."""
        emu = Mock()
        emu.is_64bit = True
        emu.memory = Mock()
        emu.memory.alloc = Mock(return_value=0x50000)
        emu.memory.write = Mock()
        return ObjCRuntime(emu)
    
    def test_nsdata_length(self, runtime):
        """Test [data length]."""
        nsdata = runtime.get_class('NSData')
        obj = runtime.alloc_object(nsdata)
        obj.set_ivar('_bytes', b'\x01\x02\x03\x04')
        
        result = runtime.msg_send(obj.address, 'length')
        assert result == 4
    
    def test_nsdata_length_empty(self, runtime):
        """Test [data length] for empty data."""
        nsdata = runtime.get_class('NSData')
        obj = runtime.alloc_object(nsdata)
        
        result = runtime.msg_send(obj.address, 'length')
        assert result == 0
    
    def test_nsdata_bytes(self, runtime):
        """Test [data bytes]."""
        nsdata = runtime.get_class('NSData')
        obj = runtime.alloc_object(nsdata)
        obj.set_ivar('_bytes', b'\x01\x02\x03')
        
        result = runtime.msg_send(obj.address, 'bytes')
        assert result != 0


# ============================================================================
# Tests for NSBundle Methods
# ============================================================================

class TestNSBundleMethods:
    """Tests for NSBundle method implementations."""
    
    @pytest.fixture
    def runtime(self):
        """Create runtime with mock emulator."""
        emu = Mock()
        emu.is_64bit = True
        emu.memory = Mock()
        emu.memory.alloc = Mock(return_value=0x50000)
        emu.memory.write = Mock()
        return ObjCRuntime(emu)
    
    def test_nsbundle_main_bundle(self, runtime):
        """Test [NSBundle mainBundle]."""
        nsbundle = runtime.get_class('NSBundle')
        result = runtime.msg_send(nsbundle.address, 'mainBundle')
        assert result != 0
    
    def test_nsbundle_main_bundle_singleton(self, runtime):
        """Test [NSBundle mainBundle] returns singleton."""
        nsbundle = runtime.get_class('NSBundle')
        result1 = runtime.msg_send(nsbundle.address, 'mainBundle')
        result2 = runtime.msg_send(nsbundle.address, 'mainBundle')
        assert result1 == result2
    
    def test_nsbundle_bundle_identifier(self, runtime):
        """Test [bundle bundleIdentifier]."""
        nsbundle = runtime.get_class('NSBundle')
        bundle_addr = runtime.msg_send(nsbundle.address, 'mainBundle')
        
        result = runtime.msg_send(bundle_addr, 'bundleIdentifier')
        assert result != 0


# ============================================================================
# Tests for UIKit Classes
# ============================================================================

class TestUIKitClasses:
    """Tests for UIKit class initialization."""
    
    @pytest.fixture
    def runtime(self):
        """Create runtime with mock emulator."""
        emu = Mock()
        emu.is_64bit = True
        emu.memory = Mock()
        return ObjCRuntime(emu)
    
    def test_uiapplication_class_exists(self, runtime):
        """Test UIApplication class is registered."""
        assert 'UIApplication' in runtime.classes
    
    def test_uidevice_class_exists(self, runtime):
        """Test UIDevice class is registered."""
        assert 'UIDevice' in runtime.classes
    
    def test_uiscreen_class_exists(self, runtime):
        """Test UIScreen class is registered."""
        assert 'UIScreen' in runtime.classes
    
    def test_uiwindow_class_exists(self, runtime):
        """Test UIWindow class is registered."""
        assert 'UIWindow' in runtime.classes
    
    def test_uiview_class_exists(self, runtime):
        """Test UIView class is registered."""
        assert 'UIView' in runtime.classes
    
    def test_uiviewcontroller_class_exists(self, runtime):
        """Test UIViewController class is registered."""
        assert 'UIViewController' in runtime.classes


# ============================================================================
# Tests for 32-bit Support
# ============================================================================

class TestRuntime32Bit:
    """Tests for 32-bit runtime support."""
    
    def test_runtime_32bit_addresses(self):
        """Test 32-bit address allocation."""
        emu = Mock()
        emu.is_64bit = False
        emu.memory = Mock()
        runtime = ObjCRuntime(emu)
        
        # Check addresses are in 32-bit range
        assert runtime.next_object_address < 0x100000000
        assert runtime.next_selector_address < 0x100000000
        assert runtime.next_class_address < 0x100000000


# ============================================================================
# Tests for Edge Cases
# ============================================================================

class TestObjCEdgeCases:
    """Tests for edge cases and error handling."""
    
    @pytest.fixture
    def runtime(self):
        """Create runtime with mock emulator."""
        emu = Mock()
        emu.is_64bit = True
        emu.memory = Mock()
        emu.memory.alloc = Mock(return_value=0x50000)
        emu.memory.write = Mock()
        return ObjCRuntime(emu)
    
    def test_class_metaclass_created(self, runtime):
        """Test metaclass is created for registered class."""
        cls = runtime.register_class('TestClass')
        assert cls.metaclass is not None
        assert cls.metaclass.name == 'TestClass_meta'
    
    def test_class_instance_size_inherited(self, runtime):
        """Test instance size inherits from superclass."""
        nsobject = runtime.get_class('NSObject')
        cls = runtime.register_class('TestClass', superclass=nsobject)
        assert cls.instance_size == nsobject.instance_size + 8
    
    def test_nsstring_without_value(self, runtime):
        """Test NSString length without _value set."""
        nsstring = runtime.get_class('NSString')
        obj = runtime.alloc_object(nsstring)
        
        result = runtime.msg_send(obj.address, 'length')
        assert result == 0
    
    def test_nsstring_utf8string_without_value(self, runtime):
        """Test NSString UTF8String without _value."""
        nsstring = runtime.get_class('NSString')
        obj = runtime.alloc_object(nsstring)
        
        result = runtime.msg_send(obj.address, 'UTF8String')
        assert result == 0
    
    def test_nsnumber_int_value_without_value(self, runtime):
        """Test NSNumber intValue without _value."""
        nsnumber = runtime.get_class('NSNumber')
        obj = runtime.alloc_object(nsnumber)
        
        result = runtime.msg_send(obj.address, 'intValue')
        assert result == 0
    
    def test_responds_to_selector(self, runtime):
        """Test respondsToSelector method."""
        nsobject = runtime.get_class('NSObject')
        obj = runtime.alloc_object(nsobject)
        
        sel = runtime.get_selector('init')
        result = runtime.msg_send(obj.address, 'respondsToSelector:', sel.address)
        assert result == 1
    
    def test_responds_to_selector_unknown(self, runtime):
        """Test respondsToSelector for unknown selector."""
        nsobject = runtime.get_class('NSObject')
        obj = runtime.alloc_object(nsobject)
        
        sel = runtime.get_selector('unknownMethod')
        result = runtime.msg_send(obj.address, 'respondsToSelector:', sel.address)
        assert result == 0
    
    def test_nsdictionary_object_for_key(self, runtime):
        """Test NSDictionary objectForKey."""
        nsdict = runtime.get_class('NSDictionary')
        obj = runtime.alloc_object(nsdict)
        obj.set_ivar('_items', {100: 200, 300: 400})
        
        result = runtime.msg_send(obj.address, 'objectForKey:', 100)
        assert result == 200
    
    def test_nsdictionary_object_for_key_not_found(self, runtime):
        """Test NSDictionary objectForKey not found."""
        nsdict = runtime.get_class('NSDictionary')
        obj = runtime.alloc_object(nsdict)
        
        result = runtime.msg_send(obj.address, 'objectForKey:', 999)
        assert result == 0
