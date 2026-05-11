"""
Tests for the import formats module.
"""

import pytest
import json
import base64
from pyunidbg.import_formats import (
    ImportFormat,
    ImportDataType,
    ImportOptions,
    ImportResult,
    ValidationError,
    JSONImporter,
    YAMLImporter,
    BinaryImporter,
    CSVImporter,
    XMLImporter,
    IDAExportImporter,
    GhidraExportImporter,
    ImportManager,
    create_import_manager,
    quick_import,
    import_json,
)


# =============================================================================
# Enum Tests
# =============================================================================

class TestImportFormat:
    """Tests for ImportFormat enum."""
    
    def test_format_values(self):
        """Test format values."""
        assert ImportFormat.JSON.name == "JSON"
        assert ImportFormat.YAML.name == "YAML"
        assert ImportFormat.BINARY.name == "BINARY"
        assert ImportFormat.CSV.name == "CSV"
        assert ImportFormat.XML.name == "XML"
        assert ImportFormat.AUTO_DETECT.name == "AUTO_DETECT"


class TestImportDataType:
    """Tests for ImportDataType enum."""
    
    def test_data_type_values(self):
        """Test data type values."""
        assert ImportDataType.MEMORY.name == "MEMORY"
        assert ImportDataType.TRACE.name == "TRACE"
        assert ImportDataType.FUNCTIONS.name == "FUNCTIONS"
        assert ImportDataType.MIXED.name == "MIXED"


# =============================================================================
# Data Class Tests
# =============================================================================

class TestImportOptions:
    """Tests for ImportOptions dataclass."""
    
    def test_default_options(self):
        """Test default options."""
        options = ImportOptions()
        assert options.format == ImportFormat.AUTO_DETECT
        assert options.encoding == 'utf-8'
        assert options.strict is False
    
    def test_custom_options(self):
        """Test custom options."""
        options = ImportOptions(
            format=ImportFormat.JSON,
            strict=True,
            validate=False,
        )
        assert options.format == ImportFormat.JSON
        assert options.strict is True
        assert options.validate is False
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        options = ImportOptions(format=ImportFormat.YAML)
        d = options.to_dict()
        assert d['format'] == 'YAML'
        assert 'encoding' in d


class TestImportResult:
    """Tests for ImportResult dataclass."""
    
    def test_success_result(self):
        """Test successful result."""
        result = ImportResult(
            success=True,
            format=ImportFormat.JSON,
            data_type=ImportDataType.FUNCTIONS,
            data={'functions': [{'name': 'test'}]},
        )
        assert result.success is True
        assert "successful" in str(result)
    
    def test_failure_result(self):
        """Test failed result."""
        result = ImportResult(
            success=False,
            format=ImportFormat.JSON,
            data_type=ImportDataType.MIXED,
            data={},
            error="Parse error",
        )
        assert result.success is False
        assert "failed" in str(result)
    
    def test_result_with_warnings(self):
        """Test result with warnings."""
        result = ImportResult(
            success=True,
            format=ImportFormat.JSON,
            data_type=ImportDataType.MEMORY,
            data={},
            warnings=["Missing field X", "Missing field Y"],
        )
        assert len(result.warnings) == 2
        assert "warnings" in str(result)
    
    def test_data_accessors(self):
        """Test data accessor properties."""
        result = ImportResult(
            success=True,
            format=ImportFormat.JSON,
            data_type=ImportDataType.MIXED,
            data={
                'memory': [{'start': 0x1000}],
                'functions': [{'name': 'main'}],
                'annotations': [{'comment': 'test'}],
                'trace': [{'address': 0x1000}],
            },
        )
        assert len(result.memory_regions) == 1
        assert len(result.functions) == 1
        assert len(result.annotations) == 1
        assert len(result.trace) == 1


class TestValidationError:
    """Tests for ValidationError dataclass."""
    
    def test_create_error(self):
        """Test creating validation error."""
        error = ValidationError(
            field='address',
            message='Missing required field',
        )
        assert error.field == 'address'
        assert error.severity == 'error'
    
    def test_str_representation(self):
        """Test string representation."""
        error = ValidationError(
            field='size',
            message='Invalid value',
            severity='warning',
        )
        s = str(error)
        assert 'WARNING' in s
        assert 'size' in s


# =============================================================================
# JSON Importer Tests
# =============================================================================

class TestJSONImporter:
    """Tests for JSONImporter class."""
    
    def test_create_importer(self):
        """Test creating importer."""
        importer = JSONImporter()
        assert importer.format == ImportFormat.JSON
        assert '.json' in importer.extensions
    
    def test_can_import_valid_json(self):
        """Test detecting valid JSON."""
        importer = JSONImporter()
        assert importer.can_import(b'{"key": "value"}') is True
        assert importer.can_import(b'[1, 2, 3]') is True
    
    def test_can_import_invalid_data(self):
        """Test detecting non-JSON data."""
        importer = JSONImporter()
        assert importer.can_import(b'<xml>not json</xml>') is False
        assert importer.can_import(b'plain text') is False
    
    def test_import_simple_json(self):
        """Test importing simple JSON."""
        importer = JSONImporter()
        data = b'{"key": "value", "number": 42}'
        options = ImportOptions()
        
        result = importer.import_data(data, options)
        assert result.success is True
        assert result.data['key'] == 'value'
        assert result.data['number'] == 42
    
    def test_import_json_with_functions(self):
        """Test importing JSON with functions."""
        importer = JSONImporter()
        data = b'{"functions": [{"address": 4096, "name": "main"}]}'
        options = ImportOptions()
        
        result = importer.import_data(data, options)
        assert result.success is True
        assert result.data_type == ImportDataType.FUNCTIONS
    
    def test_import_json_with_trace(self):
        """Test importing JSON with trace."""
        importer = JSONImporter()
        data = b'{"trace": [{"address": 4096, "instruction": "nop"}]}'
        options = ImportOptions()
        
        result = importer.import_data(data, options)
        assert result.success is True
        assert result.data_type == ImportDataType.TRACE
    
    def test_import_invalid_json(self):
        """Test importing invalid JSON."""
        importer = JSONImporter()
        data = b'{"incomplete": '
        options = ImportOptions()
        
        result = importer.import_data(data, options)
        assert result.success is False
        assert 'parse error' in result.error.lower()
    
    def test_import_with_validation(self):
        """Test import with validation warnings."""
        importer = JSONImporter()
        data = b'{"functions": [{"name": "test"}]}'  # Missing address
        options = ImportOptions(validate=True)
        
        result = importer.import_data(data, options)
        assert result.success is True
        assert len(result.warnings) > 0


# =============================================================================
# YAML Importer Tests
# =============================================================================

class TestYAMLImporter:
    """Tests for YAMLImporter class."""
    
    def test_create_importer(self):
        """Test creating importer."""
        importer = YAMLImporter()
        assert importer.format == ImportFormat.YAML
        assert '.yaml' in importer.extensions
    
    def test_can_import_valid_yaml(self):
        """Test detecting valid YAML."""
        importer = YAMLImporter()
        assert importer.can_import(b'key: value') is True
        assert importer.can_import(b'---\nname: test') is True
    
    def test_import_simple_yaml(self):
        """Test importing simple YAML."""
        importer = YAMLImporter()
        data = b'name: test\nvalue: 123'
        options = ImportOptions()
        
        result = importer.import_data(data, options)
        assert result.success is True
        assert result.data['name'] == 'test'
        assert result.data['value'] == 123
    
    def test_import_yaml_with_boolean(self):
        """Test importing YAML with boolean values."""
        importer = YAMLImporter()
        data = b'enabled: true\ndisabled: false'
        options = ImportOptions()
        
        result = importer.import_data(data, options)
        assert result.success is True
        assert result.data['enabled'] is True
        assert result.data['disabled'] is False


# =============================================================================
# Binary Importer Tests
# =============================================================================

class TestBinaryImporter:
    """Tests for BinaryImporter class."""
    
    def test_create_importer(self):
        """Test creating importer."""
        importer = BinaryImporter()
        assert importer.format == ImportFormat.BINARY
        assert '.bin' in importer.extensions
    
    def test_can_import_valid_binary(self):
        """Test detecting valid binary format."""
        importer = BinaryImporter()
        assert importer.can_import(b'PYUDB' + b'\x00' * 10) is True
        assert importer.can_import(b'WRONG' + b'\x00' * 10) is False
    
    def test_import_invalid_magic(self):
        """Test importing with invalid magic."""
        importer = BinaryImporter()
        data = b'WRONG'
        options = ImportOptions()
        
        result = importer.import_data(data, options)
        assert result.success is False
        assert 'magic' in result.error.lower()
    
    def test_import_valid_header(self):
        """Test importing valid header only."""
        import struct
        
        importer = BinaryImporter()
        data = b'PYUDB' + struct.pack('<H', 1) + struct.pack('<I', 0)
        options = ImportOptions()
        
        result = importer.import_data(data, options)
        assert result.success is True


# =============================================================================
# CSV Importer Tests
# =============================================================================

class TestCSVImporter:
    """Tests for CSVImporter class."""
    
    def test_create_importer(self):
        """Test creating importer."""
        importer = CSVImporter()
        assert importer.format == ImportFormat.CSV
        assert '.csv' in importer.extensions
    
    def test_can_import_valid_csv(self):
        """Test detecting valid CSV."""
        importer = CSVImporter()
        assert importer.can_import(b'a,b,c\n1,2,3') is True
        assert importer.can_import(b'single line') is False
    
    def test_import_trace_csv(self):
        """Test importing trace CSV."""
        importer = CSVImporter()
        data = b'address,instruction\n0x1000,nop\n0x1001,ret'
        options = ImportOptions()
        
        result = importer.import_data(data, options)
        assert result.success is True
        assert result.data_type == ImportDataType.TRACE
        assert len(result.data['trace']) == 2
    
    def test_import_functions_csv(self):
        """Test importing functions CSV."""
        importer = CSVImporter()
        data = b'address,name,size\n0x1000,main,256\n0x2000,helper,64'
        options = ImportOptions()
        
        result = importer.import_data(data, options)
        assert result.success is True
        assert result.data_type == ImportDataType.FUNCTIONS
    
    def test_import_with_quoted_values(self):
        """Test importing CSV with quoted values."""
        importer = CSVImporter()
        data = b'name,comment\nmain,"Contains, comma"'
        options = ImportOptions()
        
        result = importer.import_data(data, options)
        assert result.success is True
        # Value should have comma preserved (stored in annotations due to 'comment' header)
        assert 'comma' in result.data['annotations'][0]['comment']
    
    def test_import_hex_values(self):
        """Test importing hex values."""
        importer = CSVImporter()
        data = b'address,value\n0x1000,0xff'
        options = ImportOptions()
        
        result = importer.import_data(data, options)
        assert result.success is True
        assert result.data['items'][0]['address'] == 0x1000


# =============================================================================
# XML Importer Tests
# =============================================================================

class TestXMLImporter:
    """Tests for XMLImporter class."""
    
    def test_create_importer(self):
        """Test creating importer."""
        importer = XMLImporter()
        assert importer.format == ImportFormat.XML
        assert '.xml' in importer.extensions
    
    def test_can_import_valid_xml(self):
        """Test detecting valid XML."""
        importer = XMLImporter()
        assert importer.can_import(b'<?xml version="1.0"?><root/>') is True
        assert importer.can_import(b'<root>content</root>') is True
        assert importer.can_import(b'{"not": "xml"}') is False
    
    def test_import_simple_xml(self):
        """Test importing simple XML."""
        importer = XMLImporter()
        data = b'<root><name>test</name><value>42</value></root>'
        options = ImportOptions()
        
        result = importer.import_data(data, options)
        assert result.success is True


# =============================================================================
# IDA Export Importer Tests
# =============================================================================

class TestIDAExportImporter:
    """Tests for IDAExportImporter class."""
    
    def test_create_importer(self):
        """Test creating importer."""
        importer = IDAExportImporter()
        assert importer.format == ImportFormat.IDA_EXPORT
    
    def test_can_import_ida_script(self):
        """Test detecting IDA script."""
        importer = IDAExportImporter()
        assert importer.can_import(b'MakeName(0x1000, "test")') is True
        assert importer.can_import(b'set_name(0x1000, "test")') is True
    
    def test_import_function_renames(self):
        """Test importing function renames."""
        importer = IDAExportImporter()
        data = b'''
ida_name.set_name(0x401000, "decryption_routine", ida_name.SN_FORCE)
ida_name.set_name(0x402000, "main_loop", ida_name.SN_FORCE)
'''
        options = ImportOptions()
        
        result = importer.import_data(data, options)
        assert result.success is True
        assert len(result.data['functions']) == 2
        assert result.data['functions'][0]['name'] == 'decryption_routine'
    
    def test_import_comments(self):
        """Test importing comments."""
        importer = IDAExportImporter()
        data = b'''
idc.set_cmt(0x401000, "Entry point", 0)
'''
        options = ImportOptions()
        
        result = importer.import_data(data, options)
        assert result.success is True
        assert len(result.data['annotations']) == 1


# =============================================================================
# Ghidra Export Importer Tests
# =============================================================================

class TestGhidraExportImporter:
    """Tests for GhidraExportImporter class."""
    
    def test_create_importer(self):
        """Test creating importer."""
        importer = GhidraExportImporter()
        assert importer.format == ImportFormat.GHIDRA_EXPORT
    
    def test_can_import_ghidra_script(self):
        """Test detecting Ghidra script."""
        importer = GhidraExportImporter()
        assert importer.can_import(b'currentProgram.getFunctionManager()') is True
        assert importer.can_import(b'from ghidra.program import') is True


# =============================================================================
# Import Manager Tests
# =============================================================================

class TestImportManager:
    """Tests for ImportManager class."""
    
    def test_create_manager(self):
        """Test creating manager."""
        manager = ImportManager()
        assert manager is not None
    
    def test_get_importer(self):
        """Test getting importer by format."""
        manager = ImportManager()
        
        json_importer = manager.get_importer(ImportFormat.JSON)
        assert json_importer is not None
        assert json_importer.format == ImportFormat.JSON
    
    def test_get_supported_formats(self):
        """Test getting supported formats."""
        manager = ImportManager()
        formats = manager.get_supported_formats()
        
        assert ImportFormat.JSON in formats
        assert ImportFormat.YAML in formats
        assert ImportFormat.CSV in formats
    
    def test_auto_detect_json(self):
        """Test auto-detecting JSON format."""
        manager = ImportManager()
        data = b'{"test": "data"}'
        
        format_type = manager.auto_detect_format(data)
        assert format_type == ImportFormat.JSON
    
    def test_auto_detect_yaml(self):
        """Test auto-detecting YAML format."""
        manager = ImportManager()
        data = b'key: value\nother: data'
        
        format_type = manager.auto_detect_format(data)
        assert format_type == ImportFormat.YAML
    
    def test_auto_detect_binary(self):
        """Test auto-detecting binary format."""
        manager = ImportManager()
        data = b'PYUDB' + b'\x00' * 10
        
        format_type = manager.auto_detect_format(data)
        assert format_type == ImportFormat.BINARY
    
    def test_import_with_auto_detect(self):
        """Test import with auto-detection."""
        manager = ImportManager()
        data = b'{"functions": [{"address": 4096, "name": "main"}]}'
        
        result = manager.import_data(data)
        assert result.success is True
        assert result.format == ImportFormat.JSON
    
    def test_import_with_explicit_format(self):
        """Test import with explicit format."""
        manager = ImportManager()
        data = b'{"key": "value"}'
        options = ImportOptions(format=ImportFormat.JSON)
        
        result = manager.import_data(data, options)
        assert result.success is True
    
    def test_import_unknown_format(self):
        """Test import with unknown format."""
        manager = ImportManager()
        data = b'\x00\x01\x02\x03'  # Random binary
        
        result = manager.import_data(data)
        # Should fail to auto-detect or import
        # (unless binary importer catches it, which it won't due to magic mismatch)
    
    def test_get_extensions(self):
        """Test getting file extensions."""
        manager = ImportManager()
        
        json_exts = manager.get_extensions(ImportFormat.JSON)
        assert '.json' in json_exts
        
        csv_exts = manager.get_extensions(ImportFormat.CSV)
        assert '.csv' in csv_exts


# =============================================================================
# Helper Function Tests
# =============================================================================

class TestHelperFunctions:
    """Tests for helper functions."""
    
    def test_create_import_manager(self):
        """Test create_import_manager helper."""
        manager = create_import_manager()
        assert isinstance(manager, ImportManager)
    
    def test_quick_import_json(self):
        """Test quick_import with JSON."""
        data = b'{"quick": "test"}'
        result = quick_import(data, ImportFormat.JSON)
        assert result.success is True
        assert result.data['quick'] == 'test'
    
    def test_quick_import_auto_detect(self):
        """Test quick_import with auto-detection."""
        data = b'{"auto": "detect"}'
        result = quick_import(data)
        assert result.success is True
    
    def test_import_json_helper(self):
        """Test import_json helper."""
        data = b'{"helper": "function"}'
        result = import_json(data)
        assert result.success is True
        assert result.data['helper'] == 'function'


# =============================================================================
# Integration Tests
# =============================================================================

class TestImportIntegration:
    """Integration tests for import functionality."""
    
    def test_roundtrip_json(self):
        """Test JSON roundtrip (serialize then import)."""
        original_data = {
            'functions': [
                {'address': 0x1000, 'name': 'main', 'size': 256},
                {'address': 0x2000, 'name': 'helper', 'size': 64},
            ],
            'annotations': [
                {'address': 0x1000, 'comment': 'Entry point'},
            ],
        }
        
        # Serialize
        json_bytes = json.dumps(original_data).encode('utf-8')
        
        # Import
        manager = create_import_manager()
        result = manager.import_data(json_bytes)
        
        assert result.success is True
        assert len(result.functions) == 2
        assert len(result.annotations) == 1
        assert result.functions[0]['name'] == 'main'
    
    def test_import_multi_format(self):
        """Test importing from multiple formats."""
        manager = create_import_manager()
        
        # JSON
        json_result = manager.import_data(
            b'{"test": "json"}',
            ImportOptions(format=ImportFormat.JSON)
        )
        assert json_result.success is True
        
        # CSV
        csv_result = manager.import_data(
            b'a,b\n1,2',
            ImportOptions(format=ImportFormat.CSV)
        )
        assert csv_result.success is True
    
    def test_import_with_validation(self):
        """Test import with data validation."""
        manager = create_import_manager()
        
        # Valid data
        valid_data = b'{"functions": [{"address": 4096, "name": "main"}]}'
        result = manager.import_data(valid_data, ImportOptions(validate=True))
        assert result.success is True
        assert len(result.warnings) == 0
        
        # Data with missing fields
        invalid_data = b'{"functions": [{"name": "incomplete"}]}'
        result = manager.import_data(invalid_data, ImportOptions(validate=True))
        assert result.success is True  # Still imports but with warnings
        assert len(result.warnings) > 0
    
    def test_ida_ghidra_interop(self):
        """Test importing IDA exports."""
        manager = create_import_manager()
        
        ida_data = b'''
import idc
ida_name.set_name(0x401000, "malware_main", ida_name.SN_FORCE)
ida_name.set_name(0x402000, "decrypt_string", ida_name.SN_FORCE)
idc.set_cmt(0x401000, "Entry point for malware", 0)
'''
        
        result = manager.import_data(ida_data, ImportOptions(format=ImportFormat.IDA_EXPORT))
        assert result.success is True
        assert len(result.functions) >= 2


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
