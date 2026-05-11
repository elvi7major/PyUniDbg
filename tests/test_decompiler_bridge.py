"""
Tests for the decompiler bridge module.
"""

import pytest
from pyunidbg.decompiler_bridge import (
    DecompilerType,
    VariableType,
    ReferenceType,
    TypeCategory,
    DataType,
    Variable,
    CrossReference,
    FunctionSignature,
    DecompiledFunction,
    Annotation,
    IDAProBackend,
    GhidraBackend,
    BinaryNinjaBackend,
    TypeManager,
    DecompilerBridge,
    create_decompiler_bridge,
    create_primitive_type,
    create_sample_function,
)


# =============================================================================
# Enum Tests
# =============================================================================

class TestDecompilerType:
    """Tests for DecompilerType enum."""
    
    def test_ida_pro(self):
        """Test IDA Pro type."""
        assert DecompilerType.IDA_PRO.name == "IDA_PRO"
    
    def test_ghidra(self):
        """Test Ghidra type."""
        assert DecompilerType.GHIDRA.name == "GHIDRA"
    
    def test_binary_ninja(self):
        """Test Binary Ninja type."""
        assert DecompilerType.BINARY_NINJA.name == "BINARY_NINJA"


class TestVariableType:
    """Tests for VariableType enum."""
    
    def test_variable_types(self):
        """Test variable type values."""
        assert VariableType.LOCAL.name == "LOCAL"
        assert VariableType.PARAMETER.name == "PARAMETER"
        assert VariableType.GLOBAL.name == "GLOBAL"
        assert VariableType.STACK.name == "STACK"
        assert VariableType.REGISTER.name == "REGISTER"


class TestReferenceType:
    """Tests for ReferenceType enum."""
    
    def test_reference_types(self):
        """Test reference type values."""
        assert ReferenceType.CALL.name == "CALL"
        assert ReferenceType.JUMP.name == "JUMP"
        assert ReferenceType.READ.name == "READ"
        assert ReferenceType.WRITE.name == "WRITE"


class TestTypeCategory:
    """Tests for TypeCategory enum."""
    
    def test_type_categories(self):
        """Test type category values."""
        assert TypeCategory.PRIMITIVE.name == "PRIMITIVE"
        assert TypeCategory.POINTER.name == "POINTER"
        assert TypeCategory.STRUCT.name == "STRUCT"
        assert TypeCategory.ARRAY.name == "ARRAY"


# =============================================================================
# Data Class Tests
# =============================================================================

class TestDataType:
    """Tests for DataType dataclass."""
    
    def test_create_type(self):
        """Test creating a data type."""
        dt = DataType(
            name='int',
            category=TypeCategory.PRIMITIVE,
            size=4,
            alignment=4,
            is_signed=True,
        )
        assert dt.name == 'int'
        assert dt.size == 4
        assert dt.is_signed is True
    
    def test_str_representation(self):
        """Test string representation."""
        dt = DataType(
            name='int',
            category=TypeCategory.PRIMITIVE,
            size=4,
        )
        assert str(dt) == 'int'
    
    def test_const_volatile_str(self):
        """Test const/volatile in string."""
        dt = DataType(
            name='int',
            category=TypeCategory.PRIMITIVE,
            size=4,
            is_const=True,
            is_volatile=True,
        )
        s = str(dt)
        assert 'const' in s
        assert 'volatile' in s
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        dt = DataType(
            name='int',
            category=TypeCategory.PRIMITIVE,
            size=4,
            alignment=4,
        )
        d = dt.to_dict()
        assert d['name'] == 'int'
        assert d['category'] == 'PRIMITIVE'
        assert d['size'] == 4


class TestVariable:
    """Tests for Variable dataclass."""
    
    def test_create_variable(self):
        """Test creating a variable."""
        dt = DataType(name='int', category=TypeCategory.PRIMITIVE, size=4)
        var = Variable(
            name='count',
            var_type=VariableType.LOCAL,
            data_type=dt,
        )
        assert var.name == 'count'
        assert var.var_type == VariableType.LOCAL
    
    def test_str_representation(self):
        """Test string representation."""
        dt = DataType(name='int', category=TypeCategory.PRIMITIVE, size=4)
        var = Variable(name='x', var_type=VariableType.LOCAL, data_type=dt)
        assert str(var) == 'int x'
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        dt = DataType(name='char', category=TypeCategory.PRIMITIVE, size=1)
        var = Variable(
            name='c',
            var_type=VariableType.PARAMETER,
            data_type=dt,
            register='rdi',
        )
        d = var.to_dict()
        assert d['name'] == 'c'
        assert d['var_type'] == 'PARAMETER'
        assert d['register'] == 'rdi'


class TestCrossReference:
    """Tests for CrossReference dataclass."""
    
    def test_create_xref(self):
        """Test creating a cross-reference."""
        xref = CrossReference(
            from_addr=0x1000,
            to_addr=0x2000,
            ref_type=ReferenceType.CALL,
        )
        assert xref.from_addr == 0x1000
        assert xref.to_addr == 0x2000
        assert xref.ref_type == ReferenceType.CALL
    
    def test_str_representation(self):
        """Test string representation."""
        xref = CrossReference(
            from_addr=0x1000,
            to_addr=0x2000,
            ref_type=ReferenceType.CALL,
        )
        s = str(xref)
        assert '0x1000' in s
        assert '0x2000' in s
        assert 'CALL' in s
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        xref = CrossReference(
            from_addr=0x1000,
            to_addr=0x2000,
            ref_type=ReferenceType.JUMP,
            from_func='main',
            to_func='helper',
        )
        d = xref.to_dict()
        assert d['from_addr'] == 0x1000
        assert d['to_addr'] == 0x2000
        assert d['type'] == 'JUMP'
        assert d['from_func'] == 'main'


class TestFunctionSignature:
    """Tests for FunctionSignature dataclass."""
    
    def test_create_signature(self):
        """Test creating a signature."""
        ret_type = DataType(name='int', category=TypeCategory.PRIMITIVE, size=4)
        sig = FunctionSignature(
            name='add',
            return_type=ret_type,
            parameters=[],
        )
        assert sig.name == 'add'
        assert sig.calling_convention == 'cdecl'
    
    def test_str_representation(self):
        """Test string representation."""
        ret_type = DataType(name='void', category=TypeCategory.PRIMITIVE, size=0)
        sig = FunctionSignature(name='test', return_type=ret_type, parameters=[])
        assert str(sig) == 'void test()'
    
    def test_variadic_signature(self):
        """Test variadic function signature."""
        ret_type = DataType(name='int', category=TypeCategory.PRIMITIVE, size=4)
        sig = FunctionSignature(
            name='printf',
            return_type=ret_type,
            parameters=[],
            is_variadic=True,
        )
        s = str(sig)
        assert '...' in s
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        ret_type = DataType(name='int', category=TypeCategory.PRIMITIVE, size=4)
        sig = FunctionSignature(
            name='func',
            return_type=ret_type,
            parameters=[],
            calling_convention='fastcall',
        )
        d = sig.to_dict()
        assert d['name'] == 'func'
        assert d['calling_convention'] == 'fastcall'


class TestDecompiledFunction:
    """Tests for DecompiledFunction dataclass."""
    
    def test_create_function(self):
        """Test creating a decompiled function."""
        ret_type = DataType(name='void', category=TypeCategory.PRIMITIVE, size=0)
        sig = FunctionSignature(name='test', return_type=ret_type, parameters=[])
        
        func = DecompiledFunction(
            address=0x1000,
            name='test',
            signature=sig,
            source_code='void test(void) { }',
            local_variables=[],
            start_address=0x1000,
            end_address=0x1100,
        )
        assert func.address == 0x1000
        assert func.size == 0x100
    
    def test_size_property(self):
        """Test size property calculation."""
        func = create_sample_function(0x2000, 'calc')
        assert func.size == 0x100
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        func = create_sample_function(0x3000, 'helper')
        d = func.to_dict()
        assert d['address'] == 0x3000
        assert d['name'] == 'helper'
        assert 'signature' in d


# =============================================================================
# IDA Pro Backend Tests
# =============================================================================

class TestIDAProBackend:
    """Tests for IDAProBackend class."""
    
    def test_create_backend(self):
        """Test creating backend."""
        backend = IDAProBackend()
        assert backend.name == "IDA Pro"
        assert backend.decompiler_type == DecompilerType.IDA_PRO
    
    def test_connect_disconnect(self):
        """Test connect/disconnect."""
        backend = IDAProBackend()
        assert backend.is_connected() is False
        
        backend.connect()
        assert backend.is_connected() is True
        
        backend.disconnect()
        assert backend.is_connected() is False
    
    def test_set_get_function_name(self):
        """Test setting and getting function name."""
        backend = IDAProBackend()
        backend.connect()
        
        backend.set_function_name(0x1000, 'my_func')
        assert backend.get_function_name(0x1000) == 'my_func'
    
    def test_function_name_not_connected(self):
        """Test function name when not connected."""
        backend = IDAProBackend()
        result = backend.set_function_name(0x1000, 'test')
        assert result is False
    
    def test_add_and_get_type(self):
        """Test adding and getting types."""
        backend = IDAProBackend()
        backend.connect()
        
        dt = DataType(name='MyStruct', category=TypeCategory.STRUCT, size=16)
        backend.add_type(dt)
        
        result = backend.get_type('MyStruct')
        assert result is not None
        assert result.name == 'MyStruct'
    
    def test_set_get_comment(self):
        """Test setting and getting comments."""
        backend = IDAProBackend()
        backend.connect()
        
        backend.set_comment(0x1000, "This is a test")
        comment = backend.get_comment(0x1000)
        assert comment == "This is a test"
    
    def test_decompile_function(self):
        """Test decompiling function."""
        backend = IDAProBackend()
        backend.connect()
        
        func = create_sample_function(0x1000, 'test_func')
        backend._add_function(func)
        
        result = backend.decompile_function(0x1000)
        assert result is not None
        assert result.name == 'test_func'
    
    def test_xrefs(self):
        """Test cross-references."""
        backend = IDAProBackend()
        backend.connect()
        
        xref = CrossReference(
            from_addr=0x1000,
            to_addr=0x2000,
            ref_type=ReferenceType.CALL,
        )
        backend._add_xref(xref)
        
        xrefs_from = backend.get_xrefs_from(0x1000)
        assert len(xrefs_from) == 1
        
        xrefs_to = backend.get_xrefs_to(0x2000)
        assert len(xrefs_to) == 1
    
    def test_get_function_list(self):
        """Test getting function list."""
        backend = IDAProBackend()
        backend.connect()
        
        backend.set_function_name(0x1000, 'func1')
        backend.set_function_name(0x2000, 'func2')
        
        functions = backend.get_function_list()
        assert len(functions) == 2


# =============================================================================
# Ghidra Backend Tests
# =============================================================================

class TestGhidraBackend:
    """Tests for GhidraBackend class."""
    
    def test_create_backend(self):
        """Test creating backend."""
        backend = GhidraBackend()
        assert backend.name == "Ghidra"
        assert backend.decompiler_type == DecompilerType.GHIDRA
    
    def test_connect_with_project(self):
        """Test connecting with project path."""
        backend = GhidraBackend()
        backend.connect(project_path='/path/to/project')
        assert backend.is_connected() is True
    
    def test_decompile_function(self):
        """Test decompiling function."""
        backend = GhidraBackend()
        backend.connect()
        
        func = create_sample_function(0x1000, 'analyze_data')
        backend._add_function(func)
        
        result = backend.decompile_function(0x1000)
        assert result is not None
        assert result.name == 'analyze_data'


# =============================================================================
# Binary Ninja Backend Tests
# =============================================================================

class TestBinaryNinjaBackend:
    """Tests for BinaryNinjaBackend class."""
    
    def test_create_backend(self):
        """Test creating backend."""
        backend = BinaryNinjaBackend()
        assert backend.name == "Binary Ninja"
        assert backend.decompiler_type == DecompilerType.BINARY_NINJA
    
    def test_connect_with_binary(self):
        """Test connecting with binary path."""
        backend = BinaryNinjaBackend()
        backend.connect(binary_path='/path/to/binary')
        assert backend.is_connected() is True


# =============================================================================
# Type Manager Tests
# =============================================================================

class TestTypeManager:
    """Tests for TypeManager class."""
    
    def test_create_manager(self):
        """Test creating type manager."""
        manager = TypeManager()
        assert manager is not None
    
    def test_get_primitive_type(self):
        """Test getting primitive types."""
        manager = TypeManager()
        
        int_type = manager.get_type('int')
        assert int_type is not None
        assert int_type.size == 4
        assert int_type.is_signed is True
        
        uint_type = manager.get_type('unsigned int')
        assert uint_type is not None
        assert uint_type.is_signed is False
    
    def test_add_custom_type(self):
        """Test adding custom types."""
        manager = TypeManager()
        
        dt = DataType(name='MyType', category=TypeCategory.TYPEDEF, size=8)
        manager.add_type(dt)
        
        result = manager.get_type('MyType')
        assert result is not None
        assert result.size == 8
    
    def test_create_pointer(self):
        """Test creating pointer types."""
        manager = TypeManager()
        
        int_type = manager.get_type('int')
        ptr_type = manager.create_pointer(int_type)
        
        assert ptr_type.category == TypeCategory.POINTER
        assert ptr_type.size == 8
        assert ptr_type.name == 'int*'
    
    def test_create_array(self):
        """Test creating array types."""
        manager = TypeManager()
        
        char_type = manager.get_type('char')
        arr_type = manager.create_array(char_type, 256)
        
        assert arr_type.category == TypeCategory.ARRAY
        assert arr_type.size == 256
        assert arr_type.name == 'char[256]'
    
    def test_create_struct(self):
        """Test creating struct types."""
        manager = TypeManager()
        
        int_type = manager.get_type('int')
        char_type = manager.get_type('char')
        
        struct_type = manager.create_struct('Person', [
            ('age', int_type),
            ('initial', char_type),
        ])
        
        assert struct_type.category == TypeCategory.STRUCT
        assert struct_type.name == 'Person'
        assert len(struct_type.members) == 2
    
    def test_clear_custom_types(self):
        """Test clearing custom types."""
        manager = TypeManager()
        
        dt = DataType(name='CustomType', category=TypeCategory.TYPEDEF, size=4)
        manager.add_type(dt)
        
        manager.clear_custom_types()
        
        # Primitive should still exist
        assert manager.get_type('int') is not None
        # Custom should be gone
        assert manager.get_type('CustomType') is None
    
    def test_get_all_types(self):
        """Test getting all types."""
        manager = TypeManager()
        types = manager.get_all_types()
        
        # Should have primitive types
        assert len(types) > 0
        names = [t.name for t in types]
        assert 'int' in names
        assert 'char' in names


# =============================================================================
# Decompiler Bridge Tests
# =============================================================================

class TestDecompilerBridge:
    """Tests for DecompilerBridge class."""
    
    def test_create_bridge(self):
        """Test creating bridge."""
        bridge = DecompilerBridge()
        assert bridge is not None
        assert bridge.active_backend is None
    
    def test_register_backend(self):
        """Test registering backends."""
        bridge = DecompilerBridge()
        backend = IDAProBackend()
        
        bridge.register_backend(backend)
        assert bridge.set_active_backend(DecompilerType.IDA_PRO) is True
    
    def test_connect_to_backend(self):
        """Test connecting to a backend."""
        bridge = DecompilerBridge()
        bridge.register_backend(IDAProBackend())
        
        result = bridge.connect(DecompilerType.IDA_PRO)
        assert result is True
        assert bridge.is_connected() is True
    
    def test_connect_unknown_backend(self):
        """Test connecting to unknown backend."""
        bridge = DecompilerBridge()
        result = bridge.connect(DecompilerType.RETDEC)
        assert result is False
    
    def test_disconnect(self):
        """Test disconnecting."""
        bridge = DecompilerBridge()
        bridge.register_backend(IDAProBackend())
        bridge.connect(DecompilerType.IDA_PRO)
        
        bridge.disconnect()
        assert bridge.is_connected() is False
    
    def test_decompile(self):
        """Test decompiling."""
        bridge = DecompilerBridge()
        backend = IDAProBackend()
        backend._add_function(create_sample_function(0x1000, 'test'))
        bridge.register_backend(backend)
        bridge.connect(DecompilerType.IDA_PRO)
        
        func = bridge.decompile(0x1000)
        assert func is not None
        assert func.name == 'test'
    
    def test_decompile_not_connected(self):
        """Test decompiling when not connected."""
        bridge = DecompilerBridge()
        result = bridge.decompile(0x1000)
        assert result is None
    
    def test_function_names(self):
        """Test function name operations."""
        bridge = DecompilerBridge()
        bridge.register_backend(IDAProBackend())
        bridge.connect(DecompilerType.IDA_PRO)
        
        bridge.set_function_name(0x1000, 'renamed')
        assert bridge.get_function_name(0x1000) == 'renamed'
    
    def test_xrefs(self):
        """Test cross-reference operations."""
        bridge = DecompilerBridge()
        backend = IDAProBackend()
        
        xref = CrossReference(0x1000, 0x2000, ReferenceType.CALL)
        backend._add_xref(xref)
        
        bridge.register_backend(backend)
        bridge.connect(DecompilerType.IDA_PRO)
        
        xrefs_from = bridge.get_xrefs_from(0x1000)
        xrefs_to = bridge.get_xrefs_to(0x2000)
        
        assert len(xrefs_from) == 1
        assert len(xrefs_to) == 1
    
    def test_comments(self):
        """Test comment operations."""
        bridge = DecompilerBridge()
        bridge.register_backend(IDAProBackend())
        bridge.connect(DecompilerType.IDA_PRO)
        
        bridge.set_comment(0x1000, "Important function")
        comment = bridge.get_comment(0x1000)
        assert comment == "Important function"
    
    def test_type_manager(self):
        """Test type manager access."""
        bridge = DecompilerBridge()
        
        int_type = bridge.type_manager.get_type('int')
        assert int_type is not None
    
    def test_add_type(self):
        """Test adding types."""
        bridge = DecompilerBridge()
        bridge.register_backend(IDAProBackend())
        bridge.connect(DecompilerType.IDA_PRO)
        
        dt = DataType(name='NewType', category=TypeCategory.TYPEDEF, size=16)
        bridge.add_type(dt)
        
        result = bridge.get_type('NewType')
        assert result is not None
    
    def test_get_function_list(self):
        """Test getting function list."""
        bridge = DecompilerBridge()
        backend = IDAProBackend()
        backend.connect()
        backend.set_function_name(0x1000, 'func1')
        backend.set_function_name(0x2000, 'func2')
        
        bridge.register_backend(backend)
        bridge.connect(DecompilerType.IDA_PRO)
        
        functions = bridge.get_function_list()
        assert len(functions) == 2
    
    def test_callbacks(self):
        """Test event callbacks."""
        bridge = DecompilerBridge()
        bridge.register_backend(IDAProBackend())
        
        events = []
        bridge.add_callback('connect', lambda b: events.append('connected'))
        bridge.add_callback('disconnect', lambda b: events.append('disconnected'))
        
        bridge.connect(DecompilerType.IDA_PRO)
        bridge.disconnect()
        
        assert 'connected' in events
        assert 'disconnected' in events
    
    def test_get_summary(self):
        """Test getting summary."""
        bridge = DecompilerBridge()
        bridge.register_backend(IDAProBackend())
        bridge.register_backend(GhidraBackend())
        bridge.connect(DecompilerType.IDA_PRO)
        
        summary = bridge.get_summary()
        assert summary['connected'] is True
        assert summary['active'] == 'IDA Pro'
        assert len(summary['backends']) == 2
    
    def test_sync_annotations(self):
        """Test annotation synchronization."""
        bridge = DecompilerBridge()
        
        ida_backend = IDAProBackend()
        ghidra_backend = GhidraBackend()
        
        ida_backend.connect()
        ida_backend.set_function_name(0x1000, 'func')
        ida_backend.set_comment(0x1000, "Test comment")
        
        ghidra_backend.connect()
        
        bridge.register_backend(ida_backend)
        bridge.register_backend(ghidra_backend)
        
        synced = bridge.sync_annotations(DecompilerType.IDA_PRO, DecompilerType.GHIDRA)
        assert synced >= 0


# =============================================================================
# Helper Function Tests
# =============================================================================

class TestHelperFunctions:
    """Tests for helper functions."""
    
    def test_create_decompiler_bridge(self):
        """Test create_decompiler_bridge helper."""
        bridge = create_decompiler_bridge()
        assert isinstance(bridge, DecompilerBridge)
        
        # Should have backends registered
        assert bridge.set_active_backend(DecompilerType.IDA_PRO) is True
        assert bridge.set_active_backend(DecompilerType.GHIDRA) is True
    
    def test_create_primitive_type(self):
        """Test create_primitive_type helper."""
        int_type = create_primitive_type('int')
        assert int_type is not None
        assert int_type.size == 4
        
        unknown = create_primitive_type('unknown_type')
        assert unknown is None
    
    def test_create_sample_function(self):
        """Test create_sample_function helper."""
        func = create_sample_function(0x5000, 'sample')
        assert func.address == 0x5000
        assert func.name == 'sample'
        assert func.size == 0x100


# =============================================================================
# Integration Tests
# =============================================================================

class TestDecompilerBridgeIntegration:
    """Integration tests for decompiler bridge."""
    
    def test_full_analysis_workflow(self):
        """Test full analysis workflow."""
        bridge = create_decompiler_bridge()
        
        # Connect to IDA
        bridge.connect(DecompilerType.IDA_PRO)
        assert bridge.is_connected()
        
        # Add a function
        backend = bridge.active_backend
        func = create_sample_function(0x1000, 'main')
        backend._add_function(func)
        
        # Decompile
        result = bridge.decompile(0x1000)
        assert result is not None
        
        # Add comment
        bridge.set_comment(0x1000, "Entry point")
        assert bridge.get_comment(0x1000) == "Entry point"
        
        # Rename
        bridge.set_function_name(0x1000, 'program_entry')
        assert bridge.get_function_name(0x1000) == 'program_entry'
    
    def test_multi_backend_workflow(self):
        """Test workflow with multiple backends."""
        bridge = create_decompiler_bridge()
        
        # Connect to IDA
        bridge.connect(DecompilerType.IDA_PRO)
        bridge.set_function_name(0x1000, 'analyzed_func')
        
        # Switch to Ghidra
        bridge.disconnect()
        bridge.connect(DecompilerType.GHIDRA)
        
        # Verify connection switched
        assert bridge.active_backend.name == "Ghidra"
    
    def test_type_system_workflow(self):
        """Test type system workflow."""
        bridge = create_decompiler_bridge()
        
        # Create custom types
        int_type = bridge.type_manager.get_type('int')
        ptr_type = bridge.type_manager.create_pointer(int_type)
        
        struct_type = bridge.type_manager.create_struct('Buffer', [
            ('data', ptr_type),
            ('size', int_type),
        ])
        
        # Verify structure
        assert struct_type.category == TypeCategory.STRUCT
        assert len(struct_type.members) == 2
        
        # Add to bridge
        bridge.register_backend(IDAProBackend())
        bridge.connect(DecompilerType.IDA_PRO)
        bridge.add_type(struct_type)
        
        # Retrieve
        result = bridge.get_type('Buffer')
        assert result is not None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
