"""
Comprehensive tests for pyunidbg/import_formats.py module.
Tests all enums, dataclasses, importers, and the ImportManager.
"""

import pytest
import struct
import base64
import json
import tempfile
import os
from unittest.mock import patch, mock_open, MagicMock

from pyunidbg.import_formats import (
    # Enums
    ImportFormat,
    ImportDataType,
    # Dataclasses
    ImportOptions,
    ImportResult,
    ValidationError,
    # Importers
    Importer,
    JSONImporter,
    YAMLImporter,
    BinaryImporter,
    CSVImporter,
    XMLImporter,
    IDAExportImporter,
    GhidraExportImporter,
    # Manager
    ImportManager,
    # Helper functions
    create_import_manager,
    quick_import,
    import_json,
    import_from_file,
)


# =============================================================================
# ImportFormat enum tests
# =============================================================================

class TestImportFormat:
    """Tests for ImportFormat enum."""
    
    def test_json_format(self):
        """Test JSON format exists."""
        assert ImportFormat.JSON is not None
        
    def test_yaml_format(self):
        """Test YAML format exists."""
        assert ImportFormat.YAML is not None
        
    def test_binary_format(self):
        """Test BINARY format exists."""
        assert ImportFormat.BINARY is not None
        
    def test_csv_format(self):
        """Test CSV format exists."""
        assert ImportFormat.CSV is not None
        
    def test_xml_format(self):
        """Test XML format exists."""
        assert ImportFormat.XML is not None
        
    def test_ida_export_format(self):
        """Test IDA_EXPORT format exists."""
        assert ImportFormat.IDA_EXPORT is not None
        
    def test_ghidra_export_format(self):
        """Test GHIDRA_EXPORT format exists."""
        assert ImportFormat.GHIDRA_EXPORT is not None
        
    def test_auto_detect_format(self):
        """Test AUTO_DETECT format exists."""
        assert ImportFormat.AUTO_DETECT is not None
        
    def test_all_formats_unique(self):
        """Test all formats have unique values."""
        values = [f.value for f in ImportFormat]
        assert len(values) == len(set(values))


# =============================================================================
# ImportDataType enum tests
# =============================================================================

class TestImportDataType:
    """Tests for ImportDataType enum."""
    
    def test_memory_type(self):
        """Test MEMORY type exists."""
        assert ImportDataType.MEMORY is not None
        
    def test_registers_type(self):
        """Test REGISTERS type exists."""
        assert ImportDataType.REGISTERS is not None
        
    def test_trace_type(self):
        """Test TRACE type exists."""
        assert ImportDataType.TRACE is not None
        
    def test_functions_type(self):
        """Test FUNCTIONS type exists."""
        assert ImportDataType.FUNCTIONS is not None
        
    def test_annotations_type(self):
        """Test ANNOTATIONS type exists."""
        assert ImportDataType.ANNOTATIONS is not None
        
    def test_analysis_type(self):
        """Test ANALYSIS type exists."""
        assert ImportDataType.ANALYSIS is not None
        
    def test_config_type(self):
        """Test CONFIG type exists."""
        assert ImportDataType.CONFIG is not None
        
    def test_mixed_type(self):
        """Test MIXED type exists."""
        assert ImportDataType.MIXED is not None


# =============================================================================
# ImportOptions dataclass tests
# =============================================================================

class TestImportOptions:
    """Tests for ImportOptions dataclass."""
    
    def test_default_values(self):
        """Test default values."""
        opts = ImportOptions()
        assert opts.format == ImportFormat.AUTO_DETECT
        assert opts.encoding == 'utf-8'
        assert opts.strict == False
        assert opts.merge_mode == False
        assert opts.validate == True
        assert opts.custom_parsers == {}
        
    def test_custom_values(self):
        """Test custom values."""
        opts = ImportOptions(
            format=ImportFormat.JSON,
            encoding='latin-1',
            strict=True,
            merge_mode=True,
            validate=False,
        )
        assert opts.format == ImportFormat.JSON
        assert opts.encoding == 'latin-1'
        assert opts.strict == True
        assert opts.merge_mode == True
        assert opts.validate == False
        
    def test_to_dict(self):
        """Test to_dict method."""
        opts = ImportOptions(format=ImportFormat.JSON)
        d = opts.to_dict()
        assert d['format'] == 'JSON'
        assert d['encoding'] == 'utf-8'
        assert d['strict'] == False
        assert d['merge_mode'] == False
        assert d['validate'] == True
        
    def test_custom_parsers(self):
        """Test custom parsers field."""
        custom_func = lambda x: x
        opts = ImportOptions(custom_parsers={'my_parser': custom_func})
        assert 'my_parser' in opts.custom_parsers


# =============================================================================
# ImportResult dataclass tests
# =============================================================================

class TestImportResult:
    """Tests for ImportResult dataclass."""
    
    def test_success_result(self):
        """Test successful import result."""
        result = ImportResult(
            success=True,
            format=ImportFormat.JSON,
            data_type=ImportDataType.MEMORY,
            data={'memory': [{'start': 0x1000}]},
        )
        assert result.success == True
        assert result.format == ImportFormat.JSON
        assert result.data_type == ImportDataType.MEMORY
        
    def test_failed_result(self):
        """Test failed import result."""
        result = ImportResult(
            success=False,
            format=ImportFormat.JSON,
            data_type=ImportDataType.MIXED,
            data={},
            error="Parse error",
        )
        assert result.success == False
        assert result.error == "Parse error"
        
    def test_str_success(self):
        """Test __str__ for success."""
        result = ImportResult(
            success=True,
            format=ImportFormat.JSON,
            data_type=ImportDataType.MEMORY,
            data={},
        )
        assert "successful" in str(result)
        assert "JSON" in str(result)
        
    def test_str_success_with_warnings(self):
        """Test __str__ for success with warnings."""
        result = ImportResult(
            success=True,
            format=ImportFormat.JSON,
            data_type=ImportDataType.MEMORY,
            data={},
            warnings=["Warning 1", "Warning 2"],
        )
        assert "2 warnings" in str(result)
        
    def test_str_failure(self):
        """Test __str__ for failure."""
        result = ImportResult(
            success=False,
            format=ImportFormat.JSON,
            data_type=ImportDataType.MIXED,
            data={},
            error="Test error",
        )
        assert "failed" in str(result)
        assert "Test error" in str(result)
        
    def test_memory_regions_property(self):
        """Test memory_regions property."""
        result = ImportResult(
            success=True,
            format=ImportFormat.JSON,
            data_type=ImportDataType.MEMORY,
            data={'memory': [{'start': 0x1000, 'end': 0x2000}]},
        )
        assert len(result.memory_regions) == 1
        assert result.memory_regions[0]['start'] == 0x1000
        
    def test_memory_regions_empty(self):
        """Test memory_regions property when empty."""
        result = ImportResult(
            success=True,
            format=ImportFormat.JSON,
            data_type=ImportDataType.MIXED,
            data={},
        )
        assert result.memory_regions == []
        
    def test_functions_property(self):
        """Test functions property."""
        result = ImportResult(
            success=True,
            format=ImportFormat.JSON,
            data_type=ImportDataType.FUNCTIONS,
            data={'functions': [{'address': 0x1000, 'name': 'main'}]},
        )
        assert len(result.functions) == 1
        assert result.functions[0]['name'] == 'main'
        
    def test_annotations_property(self):
        """Test annotations property."""
        result = ImportResult(
            success=True,
            format=ImportFormat.JSON,
            data_type=ImportDataType.ANNOTATIONS,
            data={'annotations': [{'address': 0x1000, 'text': 'comment'}]},
        )
        assert len(result.annotations) == 1
        
    def test_trace_property(self):
        """Test trace property."""
        result = ImportResult(
            success=True,
            format=ImportFormat.JSON,
            data_type=ImportDataType.TRACE,
            data={'trace': [{'address': 0x1000}]},
        )
        assert len(result.trace) == 1


# =============================================================================
# ValidationError dataclass tests
# =============================================================================

class TestValidationError:
    """Tests for ValidationError dataclass."""
    
    def test_basic_error(self):
        """Test basic validation error."""
        err = ValidationError(field="address", message="Invalid address")
        assert err.field == "address"
        assert err.message == "Invalid address"
        assert err.severity == "error"
        
    def test_warning_severity(self):
        """Test warning severity."""
        err = ValidationError(field="size", message="Size too large", severity="warning")
        assert err.severity == "warning"
        
    def test_str(self):
        """Test __str__."""
        err = ValidationError(field="address", message="Invalid address")
        assert "[ERROR]" in str(err)
        assert "address" in str(err)
        assert "Invalid address" in str(err)


# =============================================================================
# JSONImporter tests
# =============================================================================

class TestJSONImporter:
    """Tests for JSONImporter."""
    
    @pytest.fixture
    def importer(self):
        return JSONImporter()
    
    def test_format(self, importer):
        """Test format property."""
        assert importer.format == ImportFormat.JSON
        
    def test_extensions(self, importer):
        """Test extensions property."""
        assert '.json' in importer.extensions
        
    def test_can_import_valid_json_object(self, importer):
        """Test can_import with valid JSON object."""
        data = b'{"key": "value"}'
        assert importer.can_import(data) == True
        
    def test_can_import_valid_json_array(self, importer):
        """Test can_import with valid JSON array."""
        data = b'[1, 2, 3]'
        assert importer.can_import(data) == True
        
    def test_can_import_invalid_json(self, importer):
        """Test can_import with invalid data."""
        data = b'not json'
        assert importer.can_import(data) == False
        
    def test_can_import_binary_data(self, importer):
        """Test can_import with binary data."""
        data = b'\x00\x01\x02'
        assert importer.can_import(data) == False
        
    def test_import_data_simple(self, importer):
        """Test import_data with simple JSON."""
        data = b'{"key": "value"}'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert result.data['key'] == 'value'
        
    def test_import_data_with_memory(self, importer):
        """Test import_data with memory data."""
        data = b'{"memory": [{"start": 4096, "end": 8192}]}'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert result.data_type == ImportDataType.MEMORY
        
    def test_import_data_with_registers(self, importer):
        """Test import_data with registers data."""
        data = b'{"registers": {"rax": 1}}'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert result.data_type == ImportDataType.REGISTERS
        
    def test_import_data_with_trace(self, importer):
        """Test import_data with trace data."""
        data = b'{"trace": [{"address": 4096}]}'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert result.data_type == ImportDataType.TRACE
        
    def test_import_data_with_functions(self, importer):
        """Test import_data with functions data."""
        data = b'{"functions": [{"address": 4096, "name": "main"}]}'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert result.data_type == ImportDataType.FUNCTIONS
        
    def test_import_data_with_annotations(self, importer):
        """Test import_data with annotations data."""
        data = b'{"annotations": [{"text": "comment"}]}'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert result.data_type == ImportDataType.ANNOTATIONS
        
    def test_import_data_array(self, importer):
        """Test import_data with array."""
        data = b'[1, 2, 3]'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert result.data_type == ImportDataType.MIXED
        assert result.data['items'] == [1, 2, 3]
        
    def test_import_data_invalid_json(self, importer):
        """Test import_data with invalid JSON."""
        data = b'{invalid json'
        result = importer.import_data(data, ImportOptions())
        assert result.success == False
        assert "parse error" in result.error.lower()
        
    def test_import_data_validation_warnings(self, importer):
        """Test import_data with validation warnings."""
        data = b'{"memory": [{"size": 100}], "functions": [{"size": 10}], "trace": [{"size": 5}]}'
        result = importer.import_data(data, ImportOptions(validate=True))
        assert result.success == True
        assert len(result.warnings) > 0
        
    def test_import_data_no_validation(self, importer):
        """Test import_data without validation."""
        data = b'{"memory": [{"size": 100}]}'
        result = importer.import_data(data, ImportOptions(validate=False))
        assert result.success == True
        assert len(result.warnings) == 0
        
    def test_import_from_file(self, importer, tmp_path):
        """Test import_from_file."""
        file_path = tmp_path / "test.json"
        file_path.write_bytes(b'{"key": "value"}')
        
        result = importer.import_from_file(str(file_path), ImportOptions())
        assert result.success == True
        assert result.source == str(file_path)
        
    def test_import_from_file_not_found(self, importer):
        """Test import_from_file with non-existent file."""
        result = importer.import_from_file("/nonexistent/file.json", ImportOptions())
        assert result.success == False
        assert "not found" in result.error.lower()


# =============================================================================
# YAMLImporter tests
# =============================================================================

class TestYAMLImporter:
    """Tests for YAMLImporter."""
    
    @pytest.fixture
    def importer(self):
        return YAMLImporter()
    
    def test_format(self, importer):
        """Test format property."""
        assert importer.format == ImportFormat.YAML
        
    def test_extensions(self, importer):
        """Test extensions property."""
        assert '.yaml' in importer.extensions
        assert '.yml' in importer.extensions
        
    def test_can_import_valid_yaml(self, importer):
        """Test can_import with valid YAML."""
        data = b'key: value'
        assert importer.can_import(data) == True
        
    def test_can_import_yaml_with_header(self, importer):
        """Test can_import with YAML header."""
        data = b'---\nkey: value'
        assert importer.can_import(data) == True
        
    def test_can_import_binary_data(self, importer):
        """Test can_import with binary data."""
        data = b'\x00\x01\x02'
        assert importer.can_import(data) == False
        
    def test_import_data_simple(self, importer):
        """Test import_data with simple YAML."""
        data = b'key: value'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert result.data.get('key') == 'value'
        
    def test_import_data_with_types(self, importer):
        """Test import_data with various types."""
        data = b'''
bool_true: true
bool_false: false
null_val: null
int_val: 42
float_val: 3.14
quoted: "hello"
'''
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert result.data.get('bool_true') == True
        assert result.data.get('bool_false') == False
        assert result.data.get('null_val') is None
        assert result.data.get('int_val') == 42
        
    def test_import_data_with_array(self, importer):
        """Test import_data with inline array."""
        data = b'items: [a, b, c]'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_import_data_with_list(self, importer):
        """Test import_data with list."""
        data = b'''items:
- item1
- item2
'''
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_import_data_with_memory(self, importer):
        """Test import_data with memory key."""
        data = b'memory: true'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert result.data_type == ImportDataType.MEMORY
        
    def test_import_data_with_trace(self, importer):
        """Test import_data with trace key."""
        data = b'trace: true'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert result.data_type == ImportDataType.TRACE
        
    def test_import_data_with_functions(self, importer):
        """Test import_data with functions key."""
        data = b'functions: true'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert result.data_type == ImportDataType.FUNCTIONS
        
    def test_import_from_file(self, importer, tmp_path):
        """Test import_from_file."""
        file_path = tmp_path / "test.yaml"
        file_path.write_bytes(b'key: value')
        
        result = importer.import_from_file(str(file_path), ImportOptions())
        assert result.success == True
        assert result.source == str(file_path)
        
    def test_import_from_file_error(self, importer):
        """Test import_from_file with error."""
        result = importer.import_from_file("/nonexistent/file.yaml", ImportOptions())
        assert result.success == False


# =============================================================================
# BinaryImporter tests
# =============================================================================

class TestBinaryImporter:
    """Tests for BinaryImporter."""
    
    @pytest.fixture
    def importer(self):
        return BinaryImporter()
    
    def test_format(self, importer):
        """Test format property."""
        assert importer.format == ImportFormat.BINARY
        
    def test_extensions(self, importer):
        """Test extensions property."""
        assert '.bin' in importer.extensions
        assert '.pyudb' in importer.extensions
        
    def test_magic_constant(self, importer):
        """Test MAGIC constant."""
        assert importer.MAGIC == b'PYUDB'
        
    def test_version_constant(self, importer):
        """Test VERSION constant."""
        assert importer.VERSION == 1
        
    def test_can_import_valid_magic(self, importer):
        """Test can_import with valid magic."""
        data = b'PYUDB\x01\x00\x00\x00\x00\x00'
        assert importer.can_import(data) == True
        
    def test_can_import_invalid_magic(self, importer):
        """Test can_import with invalid magic."""
        data = b'XXXXX\x01\x00'
        assert importer.can_import(data) == False
        
    def test_import_data_invalid_magic(self, importer):
        """Test import_data with invalid magic."""
        data = b'XXXXX\x01\x00'
        result = importer.import_data(data, ImportOptions())
        assert result.success == False
        assert "magic" in result.error.lower()
        
    def test_import_data_unsupported_version(self, importer):
        """Test import_data with unsupported version."""
        data = b'PYUDB\xff\xff\x00\x00\x00\x00'
        result = importer.import_data(data, ImportOptions())
        assert result.success == False
        assert "version" in result.error.lower()
        
    def test_import_data_valid(self, importer):
        """Test import_data with valid binary data."""
        # Build valid binary data
        data = bytearray()
        data.extend(b'PYUDB')  # Magic
        data.extend(struct.pack('<H', 1))  # Version
        data.extend(struct.pack('<I', 0))  # Section count = 0
        
        result = importer.import_data(bytes(data), ImportOptions())
        assert result.success == True
        
    def test_import_data_with_memory_section(self, importer):
        """Test import_data with memory section."""
        # Build binary with memory section
        data = bytearray()
        data.extend(b'PYUDB')  # Magic
        data.extend(struct.pack('<H', 1))  # Version
        data.extend(struct.pack('<I', 1))  # Section count = 1
        
        # Memory section
        memory_data = bytearray()
        memory_data.extend(struct.pack('<Q', 0x1000))  # Start
        memory_data.extend(struct.pack('<Q', 0x2000))  # End
        memory_data.extend(struct.pack('<I', 4))  # Size
        memory_data.extend(b'\x00\x01\x02\x03')  # Data
        
        data.extend(struct.pack('<B', 1))  # Section type = Memory
        data.extend(struct.pack('<I', len(memory_data)))  # Section size
        data.extend(struct.pack('<I', 0))  # Section flags
        data.extend(memory_data)
        
        result = importer.import_data(bytes(data), ImportOptions())
        assert result.success == True
        assert 'memory' in result.data
        assert len(result.data['memory']) == 1
        
    def test_import_data_with_registers_section(self, importer):
        """Test import_data with registers section."""
        data = bytearray()
        data.extend(b'PYUDB')  # Magic
        data.extend(struct.pack('<H', 1))  # Version
        data.extend(struct.pack('<I', 1))  # Section count = 1
        
        # Registers section
        reg_data = bytearray()
        reg_data.extend(struct.pack('<I', 1))  # Count = 1
        reg_name = b'rax'
        reg_data.extend(struct.pack('<B', len(reg_name)))  # Name length
        reg_data.extend(reg_name)  # Name
        reg_data.extend(struct.pack('<Q', 0xdeadbeef))  # Value
        
        data.extend(struct.pack('<B', 2))  # Section type = Registers
        data.extend(struct.pack('<I', len(reg_data)))  # Section size
        data.extend(struct.pack('<I', 0))  # Section flags
        data.extend(reg_data)
        
        result = importer.import_data(bytes(data), ImportOptions())
        assert result.success == True
        assert 'registers' in result.data
        assert result.data['registers']['rax'] == 0xdeadbeef
        
    def test_import_data_with_trace_section(self, importer):
        """Test import_data with trace section."""
        data = bytearray()
        data.extend(b'PYUDB')  # Magic
        data.extend(struct.pack('<H', 1))  # Version
        data.extend(struct.pack('<I', 1))  # Section count = 1
        
        # Trace section
        trace_data = bytearray()
        trace_data.extend(struct.pack('<I', 1))  # Count = 1
        trace_data.extend(struct.pack('<Q', 0x1000))  # Address
        inst = b'mov eax, 1'
        trace_data.extend(struct.pack('<H', len(inst)))  # Instruction length
        trace_data.extend(inst)  # Instruction
        
        data.extend(struct.pack('<B', 3))  # Section type = Trace
        data.extend(struct.pack('<I', len(trace_data)))  # Section size
        data.extend(struct.pack('<I', 0))  # Section flags
        data.extend(trace_data)
        
        result = importer.import_data(bytes(data), ImportOptions())
        assert result.success == True
        assert 'trace' in result.data
        assert len(result.data['trace']) == 1
        
    def test_import_from_file(self, importer, tmp_path):
        """Test import_from_file."""
        file_path = tmp_path / "test.bin"
        
        # Build valid binary data
        data = bytearray()
        data.extend(b'PYUDB')  # Magic
        data.extend(struct.pack('<H', 1))  # Version
        data.extend(struct.pack('<I', 0))  # Section count = 0
        
        file_path.write_bytes(bytes(data))
        
        result = importer.import_from_file(str(file_path), ImportOptions())
        assert result.success == True
        assert result.source == str(file_path)
        
    def test_import_from_file_error(self, importer):
        """Test import_from_file with error."""
        result = importer.import_from_file("/nonexistent/file.bin", ImportOptions())
        assert result.success == False


# =============================================================================
# CSVImporter tests
# =============================================================================

class TestCSVImporter:
    """Tests for CSVImporter."""
    
    @pytest.fixture
    def importer(self):
        return CSVImporter()
    
    def test_format(self, importer):
        """Test format property."""
        assert importer.format == ImportFormat.CSV
        
    def test_extensions(self, importer):
        """Test extensions property."""
        assert '.csv' in importer.extensions
        
    def test_can_import_valid_csv(self, importer):
        """Test can_import with valid CSV."""
        data = b'header1,header2\nvalue1,value2'
        assert importer.can_import(data) == True
        
    def test_can_import_single_line(self, importer):
        """Test can_import with single line."""
        data = b'header1,header2'
        assert importer.can_import(data) == False
        
    def test_can_import_no_comma(self, importer):
        """Test can_import without comma."""
        data = b'header1\nvalue1'
        assert importer.can_import(data) == False
        
    def test_import_data_simple(self, importer):
        """Test import_data with simple CSV."""
        data = b'name,value\ntest,123'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_import_data_empty(self, importer):
        """Test import_data with empty CSV."""
        data = b''
        result = importer.import_data(data, ImportOptions())
        # Empty data returns success with empty items list
        assert result.success == True
        assert result.data.get('items') == []
        
    def test_import_data_with_quotes(self, importer):
        """Test import_data with quoted values."""
        data = b'name,value\n"test,with,comma",123'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_import_data_hex_values(self, importer):
        """Test import_data with hex values."""
        data = b'address,name\n0x1000,main'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert result.data['items'][0]['address'] == 0x1000
        
    def test_import_data_trace_type(self, importer):
        """Test import_data with trace header."""
        data = b'instruction,address\nmov eax,0x1000'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert result.data_type == ImportDataType.TRACE
        
    def test_import_data_functions_type(self, importer):
        """Test import_data with functions header."""
        data = b'name,size,address\nmain,100,0x1000'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert result.data_type == ImportDataType.FUNCTIONS
        
    def test_import_data_annotations_type(self, importer):
        """Test import_data with annotations header."""
        data = b'comment,address\ntest comment,0x1000'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert result.data_type == ImportDataType.ANNOTATIONS
        
    def test_import_from_file(self, importer, tmp_path):
        """Test import_from_file."""
        file_path = tmp_path / "test.csv"
        file_path.write_bytes(b'name,value\ntest,123')
        
        result = importer.import_from_file(str(file_path), ImportOptions())
        assert result.success == True
        assert result.source == str(file_path)
        
    def test_import_from_file_error(self, importer):
        """Test import_from_file with error."""
        result = importer.import_from_file("/nonexistent/file.csv", ImportOptions())
        assert result.success == False
        
    def test_parse_csv_line(self, importer):
        """Test _parse_csv_line method."""
        line = 'a,b,c'
        values = importer._parse_csv_line(line)
        assert values == ['a', 'b', 'c']
        
    def test_parse_csv_line_with_quotes(self, importer):
        """Test _parse_csv_line with quotes."""
        line = '"a,b",c'
        values = importer._parse_csv_line(line)
        assert len(values) == 2
        
    def test_parse_value_int(self, importer):
        """Test _parse_value with integer."""
        assert importer._parse_value('123') == 123
        
    def test_parse_value_float(self, importer):
        """Test _parse_value with float."""
        assert importer._parse_value('3.14') == 3.14
        
    def test_parse_value_hex(self, importer):
        """Test _parse_value with hex."""
        assert importer._parse_value('0x10') == 16
        
    def test_parse_value_quoted(self, importer):
        """Test _parse_value with quoted string."""
        assert importer._parse_value('"hello"') == 'hello'


# =============================================================================
# XMLImporter tests
# =============================================================================

class TestXMLImporter:
    """Tests for XMLImporter."""
    
    @pytest.fixture
    def importer(self):
        return XMLImporter()
    
    def test_format(self, importer):
        """Test format property."""
        assert importer.format == ImportFormat.XML
        
    def test_extensions(self, importer):
        """Test extensions property."""
        assert '.xml' in importer.extensions
        
    def test_can_import_valid_xml(self, importer):
        """Test can_import with valid XML."""
        data = b'<?xml version="1.0"?><root></root>'
        assert importer.can_import(data) == True
        
    def test_can_import_xml_no_header(self, importer):
        """Test can_import with XML without header."""
        data = b'<root><child/></root>'
        assert importer.can_import(data) == True
        
    def test_can_import_binary_data(self, importer):
        """Test can_import with binary data."""
        data = b'\x00\x01\x02'
        assert importer.can_import(data) == False
        
    def test_import_data_simple(self, importer):
        """Test import_data with simple XML."""
        data = b'<root><key>value</key></root>'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_import_data_self_closing(self, importer):
        """Test import_data with self-closing tags."""
        data = b'<root><item/></root>'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_import_data_with_comment(self, importer):
        """Test import_data with XML comment."""
        data = b'<!-- comment --><root></root>'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_import_data_pyunidbg_root(self, importer):
        """Test import_data with pyunidbg root element."""
        data = b'<pyunidbg><key>value</key></pyunidbg>'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_import_data_number_value(self, importer):
        """Test import_data with number value."""
        data = b'<root><count>42</count></root>'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_import_data_boolean_values(self, importer):
        """Test import_data with boolean values."""
        data = b'<root><enabled>true</enabled><disabled>false</disabled></root>'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_import_data_null_value(self, importer):
        """Test import_data with null value."""
        data = b'<root><empty>null</empty></root>'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_import_from_file(self, importer, tmp_path):
        """Test import_from_file."""
        file_path = tmp_path / "test.xml"
        file_path.write_bytes(b'<root><key>value</key></root>')
        
        result = importer.import_from_file(str(file_path), ImportOptions())
        assert result.success == True
        assert result.source == str(file_path)
        
    def test_import_from_file_error(self, importer):
        """Test import_from_file with error."""
        result = importer.import_from_file("/nonexistent/file.xml", ImportOptions())
        assert result.success == False


# =============================================================================
# IDAExportImporter tests
# =============================================================================

class TestIDAExportImporter:
    """Tests for IDAExportImporter."""
    
    @pytest.fixture
    def importer(self):
        return IDAExportImporter()
    
    def test_format(self, importer):
        """Test format property."""
        assert importer.format == ImportFormat.IDA_EXPORT
        
    def test_extensions(self, importer):
        """Test extensions property."""
        assert '.idc' in importer.extensions
        assert '.py' in importer.extensions
        
    def test_can_import_makename(self, importer):
        """Test can_import with MakeName."""
        data = b'MakeName(0x1000, "main")'
        assert importer.can_import(data) == True
        
    def test_can_import_set_name(self, importer):
        """Test can_import with set_name."""
        data = b'set_name(0x1000, "main")'
        assert importer.can_import(data) == True
        
    def test_can_import_makecomm(self, importer):
        """Test can_import with MakeComm."""
        data = b'MakeComm(0x1000, "comment")'
        assert importer.can_import(data) == True
        
    def test_can_import_invalid(self, importer):
        """Test can_import with invalid data."""
        data = b'random text'
        assert importer.can_import(data) == False
        
    def test_import_data_makename(self, importer):
        """Test import_data with MakeName."""
        data = b'MakeName(0x1000, "main")\nMakeName(0x2000, "func1")'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert len(result.data['functions']) == 2
        
    def test_import_data_set_name(self, importer):
        """Test import_data with set_name."""
        data = b'set_name(0x1000, "main", SN_NOWARN)'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert len(result.data['functions']) == 1
        assert result.data['functions'][0]['address'] == 0x1000
        
    def test_import_data_ida_name_set_name(self, importer):
        """Test import_data with ida_name.set_name."""
        data = b'ida_name.set_name(0x1000, "main")'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_import_data_makecomm(self, importer):
        """Test import_data with MakeComm."""
        data = b'MakeComm(0x1000, "this is a comment")'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert len(result.data['annotations']) == 1
        
    def test_import_data_set_cmt(self, importer):
        """Test import_data with set_cmt."""
        data = b'set_cmt(0x1000, "comment", 1)'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_import_data_idc_set_cmt(self, importer):
        """Test import_data with idc.set_cmt."""
        data = b'idc.set_cmt(0x1000, "comment")'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_import_data_mixed(self, importer):
        """Test import_data with mixed content."""
        data = b'''
MakeName(0x1000, "main")
MakeComm(0x1000, "entry point")
set_name(0x2000, "func1")
'''
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert len(result.data['functions']) >= 2
        assert len(result.data['annotations']) >= 1
        
    def test_import_from_file(self, importer, tmp_path):
        """Test import_from_file."""
        file_path = tmp_path / "test.idc"
        file_path.write_bytes(b'MakeName(0x1000, "main")')
        
        result = importer.import_from_file(str(file_path), ImportOptions())
        assert result.success == True
        assert result.source == str(file_path)
        
    def test_import_from_file_error(self, importer):
        """Test import_from_file with error."""
        result = importer.import_from_file("/nonexistent/file.idc", ImportOptions())
        assert result.success == False
        
    def test_parse_name_line_single_quotes(self, importer):
        """Test _parse_name_line with single quotes."""
        line = "MakeName(0x1000, 'main')"
        result = importer._parse_name_line(line)
        assert result is not None
        assert result['address'] == 0x1000
        assert result['name'] == 'main'


# =============================================================================
# GhidraExportImporter tests
# =============================================================================

class TestGhidraExportImporter:
    """Tests for GhidraExportImporter."""
    
    @pytest.fixture
    def importer(self):
        return GhidraExportImporter()
    
    def test_format(self, importer):
        """Test format property."""
        assert importer.format == ImportFormat.GHIDRA_EXPORT
        
    def test_extensions(self, importer):
        """Test extensions property."""
        assert '.py' in importer.extensions
        assert '.csv' in importer.extensions
        
    def test_can_import_currentprogram(self, importer):
        """Test can_import with currentProgram."""
        data = b'currentProgram.getName()'
        assert importer.can_import(data) == True
        
    def test_can_import_ghidra(self, importer):
        """Test can_import with ghidra keyword."""
        data = b'from ghidra.program import FlatProgramAPI'
        assert importer.can_import(data) == True
        
    def test_can_import_invalid(self, importer):
        """Test can_import with invalid data."""
        data = b'random text'
        assert importer.can_import(data) == False
        
    def test_import_data_setname(self, importer):
        """Test import_data with setName."""
        data = b'func.setName("main", SourceType.USER)'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert len(result.data['functions']) == 1
        
    def test_import_data_setcomment(self, importer):
        """Test import_data with setComment."""
        data = b'codeUnit.setComment(CodeUnit.EOL_COMMENT, "comment")'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert len(result.data['annotations']) == 1
        
    def test_import_data_mixed(self, importer):
        """Test import_data with mixed content."""
        data = b'''
func.setName("main")
codeUnit.setComment(CodeUnit.EOL_COMMENT, "entry")
'''
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_import_from_file(self, importer, tmp_path):
        """Test import_from_file."""
        file_path = tmp_path / "test.py"
        file_path.write_bytes(b'from ghidra.program import API')
        
        result = importer.import_from_file(str(file_path), ImportOptions())
        assert result.success == True
        assert result.source == str(file_path)
        
    def test_import_from_file_error(self, importer):
        """Test import_from_file with error."""
        result = importer.import_from_file("/nonexistent/file.py", ImportOptions())
        assert result.success == False


# =============================================================================
# ImportManager tests
# =============================================================================

class TestImportManager:
    """Tests for ImportManager."""
    
    @pytest.fixture
    def manager(self):
        return ImportManager()
    
    def test_default_importers(self, manager):
        """Test default importers are registered."""
        assert manager.get_importer(ImportFormat.JSON) is not None
        assert manager.get_importer(ImportFormat.YAML) is not None
        assert manager.get_importer(ImportFormat.BINARY) is not None
        assert manager.get_importer(ImportFormat.CSV) is not None
        assert manager.get_importer(ImportFormat.XML) is not None
        assert manager.get_importer(ImportFormat.IDA_EXPORT) is not None
        assert manager.get_importer(ImportFormat.GHIDRA_EXPORT) is not None
        
    def test_register_importer(self, manager):
        """Test register_importer."""
        class CustomImporter(Importer):
            @property
            def format(self): return ImportFormat.JSON
            @property
            def extensions(self): return ['.custom']
            def can_import(self, data): return False
            def import_data(self, data, options): return None
            def import_from_file(self, path, options): return None
            
        custom = CustomImporter()
        manager.register_importer(custom)
        assert manager.get_importer(ImportFormat.JSON) == custom
        
    def test_auto_detect_format_json(self, manager):
        """Test auto_detect_format with JSON."""
        data = b'{"key": "value"}'
        fmt = manager.auto_detect_format(data)
        assert fmt == ImportFormat.JSON
        
    def test_auto_detect_format_yaml(self, manager):
        """Test auto_detect_format with YAML."""
        data = b'---\nkey: value'
        fmt = manager.auto_detect_format(data)
        # YAML or JSON can match depending on implementation
        assert fmt != ImportFormat.AUTO_DETECT
        
    def test_auto_detect_format_binary(self, manager):
        """Test auto_detect_format with binary."""
        data = b'PYUDB\x01\x00'
        fmt = manager.auto_detect_format(data)
        assert fmt == ImportFormat.BINARY
        
    def test_auto_detect_format_unknown(self, manager):
        """Test auto_detect_format with unknown format."""
        data = b'\x00\x01\x02\x03'
        fmt = manager.auto_detect_format(data)
        assert fmt == ImportFormat.AUTO_DETECT
        
    def test_import_data_auto_detect(self, manager):
        """Test import_data with auto-detection."""
        data = b'{"key": "value"}'
        result = manager.import_data(data)
        assert result.success == True
        
    def test_import_data_specified_format(self, manager):
        """Test import_data with specified format."""
        data = b'{"key": "value"}'
        options = ImportOptions(format=ImportFormat.JSON)
        result = manager.import_data(data, options)
        assert result.success == True
        
    def test_import_data_auto_detect_fails(self, manager):
        """Test import_data when auto-detection fails."""
        data = b'\x00\x01\x02\x03'
        result = manager.import_data(data)
        assert result.success == False
        assert "auto-detect" in result.error.lower()
        
    def test_import_from_file(self, manager, tmp_path):
        """Test import_from_file."""
        file_path = tmp_path / "test.json"
        file_path.write_bytes(b'{"key": "value"}')
        
        result = manager.import_from_file(str(file_path))
        assert result.success == True
        assert result.source == str(file_path)
        
    def test_import_from_file_not_found(self, manager):
        """Test import_from_file with non-existent file."""
        result = manager.import_from_file("/nonexistent/file.json")
        assert result.success == False
        
    def test_get_supported_formats(self, manager):
        """Test get_supported_formats."""
        formats = manager.get_supported_formats()
        assert ImportFormat.JSON in formats
        assert ImportFormat.YAML in formats
        assert ImportFormat.BINARY in formats
        
    def test_get_extensions(self, manager):
        """Test get_extensions."""
        exts = manager.get_extensions(ImportFormat.JSON)
        assert '.json' in exts
        
    def test_get_extensions_unknown_format(self, manager):
        """Test get_extensions with unknown format."""
        exts = manager.get_extensions(ImportFormat.AUTO_DETECT)
        assert exts == []


# =============================================================================
# Helper function tests
# =============================================================================

class TestHelperFunctions:
    """Tests for helper functions."""
    
    def test_create_import_manager(self):
        """Test create_import_manager."""
        manager = create_import_manager()
        assert isinstance(manager, ImportManager)
        
    def test_quick_import(self):
        """Test quick_import."""
        data = b'{"key": "value"}'
        result = quick_import(data)
        assert result.success == True
        
    def test_quick_import_with_format(self):
        """Test quick_import with format."""
        data = b'{"key": "value"}'
        result = quick_import(data, ImportFormat.JSON)
        assert result.success == True
        
    def test_import_json(self):
        """Test import_json."""
        data = b'{"key": "value"}'
        result = import_json(data)
        assert result.success == True
        assert result.format == ImportFormat.JSON
        
    def test_import_from_file_helper(self, tmp_path):
        """Test import_from_file helper."""
        file_path = tmp_path / "test.json"
        file_path.write_bytes(b'{"key": "value"}')
        
        result = import_from_file(str(file_path))
        assert result.success == True
        
    def test_import_from_file_helper_with_format(self, tmp_path):
        """Test import_from_file helper with format."""
        file_path = tmp_path / "test.json"
        file_path.write_bytes(b'{"key": "value"}')
        
        result = import_from_file(str(file_path), ImportFormat.JSON)
        assert result.success == True


# =============================================================================
# Edge cases and error handling
# =============================================================================

class TestEdgeCases:
    """Tests for edge cases and error handling."""
    
    def test_json_import_encoding_error(self):
        """Test JSON import with encoding error."""
        importer = JSONImporter()
        # Invalid UTF-8 sequence
        data = b'\xff\xfe'
        result = importer.import_data(data, ImportOptions())
        assert result.success == False
        
    def test_binary_import_truncated_data(self):
        """Test binary import with truncated data."""
        importer = BinaryImporter()
        # Only magic, no version
        data = b'PYUDB'
        result = importer.import_data(data, ImportOptions())
        assert result.success == False
        
    def test_csv_with_empty_rows(self):
        """Test CSV with empty rows."""
        importer = CSVImporter()
        data = b'header1,header2\n\nvalue1,value2\n\n'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_xml_with_repeated_elements(self):
        """Test XML with repeated elements."""
        importer = XMLImporter()
        data = b'<root><item>a</item><item>b</item></root>'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_yaml_with_comments(self):
        """Test YAML with comments."""
        importer = YAMLImporter()
        data = b'# This is a comment\nkey: value'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        
    def test_ida_export_no_matches(self):
        """Test IDA export with no matches."""
        importer = IDAExportImporter()
        data = b'# Just comments\n# No actual IDA commands'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
        assert len(result.data['functions']) == 0
        
    def test_ghidra_export_no_matches(self):
        """Test Ghidra export with no matches."""
        importer = GhidraExportImporter()
        data = b'# Just comments from ghidra\n# No actual commands'
        result = importer.import_data(data, ImportOptions())
        assert result.success == True
