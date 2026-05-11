"""
Comprehensive tests for pyunidbg/export_formats.py module.
Tests all enums, dataclasses, exporters, and the ExportManager.
"""

import pytest
import struct
import base64
import json
import tempfile
from pathlib import Path
from unittest.mock import patch, mock_open, MagicMock

from pyunidbg.export_formats import (
    # Enums
    ExportFormat,
    DataCategory,
    # Dataclasses
    ExportOptions,
    ExportResult,
    MemoryRegion,
    RegisterState,
    TraceEntry,
    FunctionInfo,
    AnnotationEntry,
    # Exporters
    Exporter,
    JSONExporter,
    YAMLExporter,
    BinaryExporter,
    CSVExporter,
    XMLExporter,
    MarkdownExporter,
    IDAScriptExporter,
    GhidraScriptExporter,
    TextExporter,
    # Manager
    ExportManager,
    # Helper functions
    create_export_manager,
    quick_export,
    export_memory_dump,
    export_trace,
)


# =============================================================================
# ExportFormat enum tests
# =============================================================================

class TestExportFormat:
    """Tests for ExportFormat enum."""
    
    def test_json_format(self):
        """Test JSON format exists."""
        assert ExportFormat.JSON is not None
        
    def test_yaml_format(self):
        """Test YAML format exists."""
        assert ExportFormat.YAML is not None
        
    def test_binary_format(self):
        """Test BINARY format exists."""
        assert ExportFormat.BINARY is not None
        
    def test_csv_format(self):
        """Test CSV format exists."""
        assert ExportFormat.CSV is not None
        
    def test_xml_format(self):
        """Test XML format exists."""
        assert ExportFormat.XML is not None
        
    def test_markdown_format(self):
        """Test MARKDOWN format exists."""
        assert ExportFormat.MARKDOWN is not None
        
    def test_ida_script_format(self):
        """Test IDA_SCRIPT format exists."""
        assert ExportFormat.IDA_SCRIPT is not None
        
    def test_ghidra_script_format(self):
        """Test GHIDRA_SCRIPT format exists."""
        assert ExportFormat.GHIDRA_SCRIPT is not None
        
    def test_text_format(self):
        """Test TEXT format exists."""
        assert ExportFormat.TEXT is not None
        
    def test_all_formats_unique(self):
        """Test all formats have unique values."""
        values = [f.value for f in ExportFormat]
        assert len(values) == len(set(values))


# =============================================================================
# DataCategory enum tests
# =============================================================================

class TestDataCategory:
    """Tests for DataCategory enum."""
    
    def test_memory_category(self):
        """Test MEMORY category exists."""
        assert DataCategory.MEMORY is not None
        
    def test_registers_category(self):
        """Test REGISTERS category exists."""
        assert DataCategory.REGISTERS is not None
        
    def test_trace_category(self):
        """Test TRACE category exists."""
        assert DataCategory.TRACE is not None
        
    def test_functions_category(self):
        """Test FUNCTIONS category exists."""
        assert DataCategory.FUNCTIONS is not None
        
    def test_annotations_category(self):
        """Test ANNOTATIONS category exists."""
        assert DataCategory.ANNOTATIONS is not None
        
    def test_analysis_category(self):
        """Test ANALYSIS category exists."""
        assert DataCategory.ANALYSIS is not None
        
    def test_config_category(self):
        """Test CONFIG category exists."""
        assert DataCategory.CONFIG is not None
        
    def test_all_category(self):
        """Test ALL category exists."""
        assert DataCategory.ALL is not None


# =============================================================================
# ExportOptions dataclass tests
# =============================================================================

class TestExportOptions:
    """Tests for ExportOptions dataclass."""
    
    def test_default_values(self):
        """Test default values."""
        opts = ExportOptions()
        assert opts.format == ExportFormat.JSON
        assert opts.pretty == True
        assert opts.include_metadata == True
        assert opts.compress == False
        assert opts.encoding == 'utf-8'
        assert opts.base64_binary == True
        assert opts.include_timestamp == True
        assert DataCategory.ALL in opts.categories
        
    def test_custom_values(self):
        """Test custom values."""
        opts = ExportOptions(
            format=ExportFormat.YAML,
            pretty=False,
            include_metadata=False,
            compress=True,
            encoding='latin-1',
        )
        assert opts.format == ExportFormat.YAML
        assert opts.pretty == False
        assert opts.compress == True
        
    def test_to_dict(self):
        """Test to_dict method."""
        opts = ExportOptions(format=ExportFormat.JSON)
        d = opts.to_dict()
        assert d['format'] == 'JSON'
        assert d['pretty'] == True
        assert 'categories' in d


# =============================================================================
# ExportResult dataclass tests
# =============================================================================

class TestExportResult:
    """Tests for ExportResult dataclass."""
    
    def test_success_result(self):
        """Test successful export result."""
        result = ExportResult(
            success=True,
            format=ExportFormat.JSON,
            size=1024,
            data=b'{"test": true}',
        )
        assert result.success == True
        assert result.format == ExportFormat.JSON
        assert result.size == 1024
        
    def test_failed_result(self):
        """Test failed export result."""
        result = ExportResult(
            success=False,
            format=ExportFormat.JSON,
            size=0,
            error="Export error",
        )
        assert result.success == False
        assert result.error == "Export error"
        
    def test_str_success(self):
        """Test __str__ for success."""
        result = ExportResult(
            success=True,
            format=ExportFormat.JSON,
            size=100,
        )
        assert "successful" in str(result)
        assert "JSON" in str(result)
        assert "100" in str(result)
        
    def test_str_failure(self):
        """Test __str__ for failure."""
        result = ExportResult(
            success=False,
            format=ExportFormat.JSON,
            size=0,
            error="Test error",
        )
        assert "failed" in str(result)
        assert "Test error" in str(result)


# =============================================================================
# MemoryRegion dataclass tests
# =============================================================================

class TestMemoryRegion:
    """Tests for MemoryRegion dataclass."""
    
    def test_basic_creation(self):
        """Test basic MemoryRegion creation."""
        region = MemoryRegion(
            start=0x1000,
            end=0x2000,
            data=b'\x00' * 0x1000,
        )
        assert region.start == 0x1000
        assert region.end == 0x2000
        assert len(region.data) == 0x1000
        
    def test_size_property(self):
        """Test size property."""
        region = MemoryRegion(
            start=0x1000,
            end=0x2000,
            data=b'\x00' * 0x1000,
        )
        assert region.size == 0x1000
        
    def test_to_dict_base64(self):
        """Test to_dict with base64 encoding."""
        region = MemoryRegion(
            start=0x1000,
            end=0x1010,
            data=b'\x00\x01\x02\x03',
            permissions="rwx",
            name="test_region",
        )
        d = region.to_dict(base64_data=True)
        assert d['start'] == 0x1000
        assert d['end'] == 0x1010
        assert 'data' in d
        assert d['permissions'] == "rwx"
        
    def test_to_dict_hex(self):
        """Test to_dict with hex encoding."""
        region = MemoryRegion(
            start=0x1000,
            end=0x1004,
            data=b'\xde\xad\xbe\xef',
        )
        d = region.to_dict(base64_data=False)
        assert 'data_hex' in d
        assert d['data_hex'] == 'deadbeef'


# =============================================================================
# RegisterState dataclass tests
# =============================================================================

class TestRegisterState:
    """Tests for RegisterState dataclass."""
    
    def test_basic_creation(self):
        """Test basic RegisterState creation."""
        regs = RegisterState(
            registers={'rax': 0x100, 'rbx': 0x200},
            architecture='x86_64',
        )
        assert regs.registers['rax'] == 0x100
        assert regs.architecture == 'x86_64'
        
    def test_to_dict(self):
        """Test to_dict method."""
        regs = RegisterState(
            registers={'r0': 0, 'r1': 1},
            architecture='arm',
        )
        d = regs.to_dict()
        assert d['architecture'] == 'arm'
        assert 'registers' in d


# =============================================================================
# TraceEntry dataclass tests
# =============================================================================

class TestTraceEntry:
    """Tests for TraceEntry dataclass."""
    
    def test_basic_creation(self):
        """Test basic TraceEntry creation."""
        entry = TraceEntry(
            address=0x1000,
            instruction="mov eax, 1",
        )
        assert entry.address == 0x1000
        assert entry.instruction == "mov eax, 1"
        
    def test_with_registers(self):
        """Test with registers."""
        entry = TraceEntry(
            address=0x1000,
            instruction="mov eax, 1",
            registers={'eax': 1},
        )
        assert entry.registers == {'eax': 1}
        
    def test_to_dict(self):
        """Test to_dict method."""
        entry = TraceEntry(
            address=0x1000,
            instruction="nop",
            timestamp=1234.567,
        )
        d = entry.to_dict()
        assert d['address'] == 0x1000
        assert d['instruction'] == "nop"
        assert d['timestamp'] == 1234.567


# =============================================================================
# FunctionInfo dataclass tests
# =============================================================================

class TestFunctionInfo:
    """Tests for FunctionInfo dataclass."""
    
    def test_basic_creation(self):
        """Test basic FunctionInfo creation."""
        func = FunctionInfo(
            address=0x1000,
            name="main",
            size=100,
        )
        assert func.address == 0x1000
        assert func.name == "main"
        assert func.size == 100
        
    def test_to_dict(self):
        """Test to_dict method."""
        func = FunctionInfo(
            address=0x1000,
            name="test_func",
            size=50,
            signature="int test_func(int x)",
            xrefs_to=[0x2000, 0x3000],
            xrefs_from=[0x500],
            comments={0x1010: "loop start"},
        )
        d = func.to_dict()
        assert d['address'] == 0x1000
        assert d['name'] == "test_func"
        assert len(d['xrefs_to']) == 2
        assert '0x1010' in d['comments']


# =============================================================================
# AnnotationEntry dataclass tests
# =============================================================================

class TestAnnotationEntry:
    """Tests for AnnotationEntry dataclass."""
    
    def test_basic_creation(self):
        """Test basic AnnotationEntry creation."""
        ann = AnnotationEntry(
            address=0x1000,
            comment="Important function",
        )
        assert ann.address == 0x1000
        assert ann.comment == "Important function"
        
    def test_to_dict(self):
        """Test to_dict method."""
        ann = AnnotationEntry(
            address=0x2000,
            comment="Loop counter",
            annotation_type="inline",
            repeatable=True,
        )
        d = ann.to_dict()
        assert d['address'] == 0x2000
        assert d['type'] == "inline"
        assert d['repeatable'] == True


# =============================================================================
# JSONExporter tests
# =============================================================================

class TestJSONExporter:
    """Tests for JSONExporter."""
    
    @pytest.fixture
    def exporter(self):
        return JSONExporter()
    
    def test_format(self, exporter):
        """Test format property."""
        assert exporter.format == ExportFormat.JSON
        
    def test_extension(self, exporter):
        """Test extension property."""
        assert exporter.extension == ".json"
        
    def test_export_simple(self, exporter):
        """Test export with simple data."""
        data = {'key': 'value'}
        result = exporter.export(data, ExportOptions())
        assert result.success == True
        assert result.size > 0
        
    def test_export_pretty(self, exporter):
        """Test export with pretty printing."""
        data = {'key': 'value', 'number': 123}
        result = exporter.export(data, ExportOptions(pretty=True))
        assert result.success == True
        assert b'\n' in result.data
        
    def test_export_compact(self, exporter):
        """Test export without pretty printing."""
        data = {'key': 'value'}
        result = exporter.export(data, ExportOptions(pretty=False))
        assert result.success == True
        
    def test_export_with_bytes(self, exporter):
        """Test export with bytes data."""
        data = {'binary': b'\x00\x01\x02'}
        result = exporter.export(data, ExportOptions())
        assert result.success == True
        
    def test_export_to_file(self, exporter, tmp_path):
        """Test export_to_file."""
        data = {'test': True}
        file_path = tmp_path / "test.json"
        
        result = exporter.export_to_file(data, str(file_path), ExportOptions())
        assert result.success == True
        assert result.path == str(file_path)
        assert file_path.exists()


# =============================================================================
# YAMLExporter tests
# =============================================================================

class TestYAMLExporter:
    """Tests for YAMLExporter."""
    
    @pytest.fixture
    def exporter(self):
        return YAMLExporter()
    
    def test_format(self, exporter):
        """Test format property."""
        assert exporter.format == ExportFormat.YAML
        
    def test_extension(self, exporter):
        """Test extension property."""
        assert exporter.extension == ".yaml"
        
    def test_export_simple(self, exporter):
        """Test export with simple data."""
        data = {'key': 'value'}
        result = exporter.export(data, ExportOptions())
        assert result.success == True
        
    def test_export_with_list(self, exporter):
        """Test export with list."""
        data = {'items': [1, 2, 3]}
        result = exporter.export(data, ExportOptions())
        assert result.success == True
        
    def test_export_with_nested_dict(self, exporter):
        """Test export with nested dict."""
        data = {'outer': {'inner': 'value'}}
        result = exporter.export(data, ExportOptions())
        assert result.success == True
        
    def test_export_with_booleans(self, exporter):
        """Test export with boolean values."""
        data = {'true_val': True, 'false_val': False}
        result = exporter.export(data, ExportOptions())
        assert result.success == True
        assert b'true' in result.data
        assert b'false' in result.data
        
    def test_export_to_file(self, exporter, tmp_path):
        """Test export_to_file."""
        data = {'test': True}
        file_path = tmp_path / "test.yaml"
        
        result = exporter.export_to_file(data, str(file_path), ExportOptions())
        assert result.success == True


# =============================================================================
# BinaryExporter tests
# =============================================================================

class TestBinaryExporter:
    """Tests for BinaryExporter."""
    
    @pytest.fixture
    def exporter(self):
        return BinaryExporter()
    
    def test_format(self, exporter):
        """Test format property."""
        assert exporter.format == ExportFormat.BINARY
        
    def test_extension(self, exporter):
        """Test extension property."""
        assert exporter.extension == ".bin"
        
    def test_magic_constant(self, exporter):
        """Test MAGIC constant."""
        assert exporter.MAGIC == b'PYUDB'
        
    def test_export_empty(self, exporter):
        """Test export with empty data."""
        data = {}
        result = exporter.export(data, ExportOptions())
        assert result.success == True
        assert result.data.startswith(b'PYUDB')
        
    def test_export_with_memory(self, exporter):
        """Test export with memory data."""
        data = {
            'memory': [
                {'start': 0x1000, 'end': 0x2000, 'data': b'\x00' * 10}
            ]
        }
        result = exporter.export(data, ExportOptions())
        assert result.success == True
        
    def test_export_with_registers(self, exporter):
        """Test export with registers."""
        data = {
            'registers': {'rax': 0x100, 'rbx': 0x200}
        }
        result = exporter.export(data, ExportOptions())
        assert result.success == True
        
    def test_export_to_file(self, exporter, tmp_path):
        """Test export_to_file."""
        data = {}
        file_path = tmp_path / "test.bin"
        
        result = exporter.export_to_file(data, str(file_path), ExportOptions())
        assert result.success == True


# =============================================================================
# CSVExporter tests
# =============================================================================

class TestCSVExporter:
    """Tests for CSVExporter."""
    
    @pytest.fixture
    def exporter(self):
        return CSVExporter()
    
    def test_format(self, exporter):
        """Test format property."""
        assert exporter.format == ExportFormat.CSV
        
    def test_extension(self, exporter):
        """Test extension property."""
        assert exporter.extension == ".csv"
        
    def test_export_with_trace(self, exporter):
        """Test export with trace data."""
        data = {
            'trace': [
                {'address': 0x1000, 'instruction': 'mov eax, 1'},
                {'address': 0x1004, 'instruction': 'ret'},
            ]
        }
        result = exporter.export(data, ExportOptions())
        assert result.success == True


# =============================================================================
# XMLExporter tests
# =============================================================================

class TestXMLExporter:
    """Tests for XMLExporter."""
    
    @pytest.fixture
    def exporter(self):
        return XMLExporter()
    
    def test_format(self, exporter):
        """Test format property."""
        assert exporter.format == ExportFormat.XML
        
    def test_extension(self, exporter):
        """Test extension property."""
        assert exporter.extension == ".xml"
        
    def test_export_simple(self, exporter):
        """Test export with simple data."""
        data = {'key': 'value'}
        result = exporter.export(data, ExportOptions())
        assert result.success == True
        assert b'<?xml' in result.data


# =============================================================================
# MarkdownExporter tests
# =============================================================================

class TestMarkdownExporter:
    """Tests for MarkdownExporter."""
    
    @pytest.fixture
    def exporter(self):
        return MarkdownExporter()
    
    def test_format(self, exporter):
        """Test format property."""
        assert exporter.format == ExportFormat.MARKDOWN
        
    def test_extension(self, exporter):
        """Test extension property."""
        assert exporter.extension == ".md"
        
    def test_export_simple(self, exporter):
        """Test export with simple data."""
        data = {'title': 'Test Report'}
        result = exporter.export(data, ExportOptions())
        assert result.success == True


# =============================================================================
# IDAScriptExporter tests
# =============================================================================

class TestIDAScriptExporter:
    """Tests for IDAScriptExporter."""
    
    @pytest.fixture
    def exporter(self):
        return IDAScriptExporter()
    
    def test_format(self, exporter):
        """Test format property."""
        assert exporter.format == ExportFormat.IDA_SCRIPT
        
    def test_extension(self, exporter):
        """Test extension property."""
        assert exporter.extension == ".py"
        
    def test_export_with_functions(self, exporter):
        """Test export with function data."""
        data = {
            'functions': [
                {'address': 0x1000, 'name': 'main'},
            ]
        }
        result = exporter.export(data, ExportOptions())
        assert result.success == True


# =============================================================================
# GhidraScriptExporter tests
# =============================================================================

class TestGhidraScriptExporter:
    """Tests for GhidraScriptExporter."""
    
    @pytest.fixture
    def exporter(self):
        return GhidraScriptExporter()
    
    def test_format(self, exporter):
        """Test format property."""
        assert exporter.format == ExportFormat.GHIDRA_SCRIPT
        
    def test_extension(self, exporter):
        """Test extension property."""
        assert exporter.extension == ".py"
        
    def test_export_with_functions(self, exporter):
        """Test export with function data."""
        data = {
            'functions': [
                {'address': 0x1000, 'name': 'main'},
            ]
        }
        result = exporter.export(data, ExportOptions())
        assert result.success == True


# =============================================================================
# TextExporter tests
# =============================================================================

class TestTextExporter:
    """Tests for TextExporter."""
    
    @pytest.fixture
    def exporter(self):
        return TextExporter()
    
    def test_format(self, exporter):
        """Test format property."""
        assert exporter.format == ExportFormat.TEXT
        
    def test_extension(self, exporter):
        """Test extension property."""
        assert exporter.extension == ".txt"
        
    def test_export_simple(self, exporter):
        """Test export with simple data."""
        data = {'message': 'Hello World'}
        result = exporter.export(data, ExportOptions())
        assert result.success == True


# =============================================================================
# ExportManager tests
# =============================================================================

class TestExportManager:
    """Tests for ExportManager."""
    
    @pytest.fixture
    def manager(self):
        return ExportManager()
    
    def test_default_exporters(self, manager):
        """Test default exporters are registered."""
        assert manager.get_exporter(ExportFormat.JSON) is not None
        assert manager.get_exporter(ExportFormat.YAML) is not None
        assert manager.get_exporter(ExportFormat.BINARY) is not None
        
    def test_export(self, manager):
        """Test export method."""
        data = {'test': True}
        result = manager.export(data)
        assert result.success == True
        
    def test_export_with_format(self, manager):
        """Test export with specific format."""
        data = {'test': True}
        opts = ExportOptions(format=ExportFormat.YAML)
        result = manager.export(data, opts)
        assert result.success == True
        
    def test_get_supported_formats(self, manager):
        """Test get_supported_formats."""
        formats = manager.get_supported_formats()
        assert ExportFormat.JSON in formats
        assert ExportFormat.YAML in formats


# =============================================================================
# Helper function tests
# =============================================================================

class TestHelperFunctions:
    """Tests for helper functions."""
    
    def test_create_export_manager(self):
        """Test create_export_manager."""
        manager = create_export_manager()
        assert isinstance(manager, ExportManager)
        
    def test_quick_export(self):
        """Test quick_export."""
        data = {'key': 'value'}
        result = quick_export(data)
        assert result.success == True
        
    def test_quick_export_with_format(self):
        """Test quick_export with format."""
        data = {'key': 'value'}
        result = quick_export(data, ExportFormat.YAML)
        assert result.success == True
        
    def test_export_memory_dump(self):
        """Test export_memory_dump."""
        regions = [
            MemoryRegion(start=0x1000, end=0x1004, data=b'\x00\x01\x02\x03'),
        ]
        result = export_memory_dump(regions)
        assert result.success == True
        
    def test_export_trace(self):
        """Test export_trace."""
        trace = [
            TraceEntry(address=0x1000, instruction='nop'),
        ]
        result = export_trace(trace)
        assert result.success == True


# =============================================================================
# Edge cases
# =============================================================================

class TestEdgeCases:
    """Tests for edge cases."""
    
    def test_export_empty_data(self):
        """Test export with empty data."""
        exporter = JSONExporter()
        result = exporter.export({}, ExportOptions())
        assert result.success == True
        
    def test_export_deeply_nested(self):
        """Test export with deeply nested data."""
        exporter = JSONExporter()
        data = {'a': {'b': {'c': {'d': {'e': 'deep'}}}}}
        result = exporter.export(data, ExportOptions())
        assert result.success == True
        
    def test_export_large_list(self):
        """Test export with large list."""
        exporter = JSONExporter()
        data = {'items': list(range(1000))}
        result = exporter.export(data, ExportOptions())
        assert result.success == True
        
    def test_memory_region_zero_size(self):
        """Test MemoryRegion with zero size."""
        region = MemoryRegion(
            start=0x1000,
            end=0x1000,
            data=b'',
        )
        assert region.size == 0
        
    def test_trace_entry_empty_memory_accesses(self):
        """Test TraceEntry with empty memory accesses."""
        entry = TraceEntry(
            address=0x1000,
            instruction="nop",
            memory_accesses=[],
        )
        d = entry.to_dict()
        assert 'memory_accesses' not in d  # Empty list not included
