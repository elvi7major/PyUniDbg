"""
Tests for the export formats module.
"""

import pytest
import json
import base64
from pyunidbg.export_formats import (
    ExportFormat,
    DataCategory,
    ExportOptions,
    ExportResult,
    MemoryRegion,
    RegisterState,
    TraceEntry,
    FunctionInfo,
    AnnotationEntry,
    JSONExporter,
    YAMLExporter,
    BinaryExporter,
    CSVExporter,
    XMLExporter,
    MarkdownExporter,
    IDAScriptExporter,
    GhidraScriptExporter,
    TextExporter,
    ExportManager,
    create_export_manager,
    quick_export,
    export_memory_dump,
    export_trace,
)


# =============================================================================
# Enum Tests
# =============================================================================

class TestExportFormat:
    """Tests for ExportFormat enum."""
    
    def test_format_values(self):
        """Test format values."""
        assert ExportFormat.JSON.name == "JSON"
        assert ExportFormat.YAML.name == "YAML"
        assert ExportFormat.BINARY.name == "BINARY"
        assert ExportFormat.CSV.name == "CSV"
        assert ExportFormat.XML.name == "XML"
        assert ExportFormat.MARKDOWN.name == "MARKDOWN"


class TestDataCategory:
    """Tests for DataCategory enum."""
    
    def test_category_values(self):
        """Test category values."""
        assert DataCategory.MEMORY.name == "MEMORY"
        assert DataCategory.TRACE.name == "TRACE"
        assert DataCategory.FUNCTIONS.name == "FUNCTIONS"
        assert DataCategory.ALL.name == "ALL"


# =============================================================================
# Data Class Tests
# =============================================================================

class TestExportOptions:
    """Tests for ExportOptions dataclass."""
    
    def test_default_options(self):
        """Test default options."""
        options = ExportOptions()
        assert options.format == ExportFormat.JSON
        assert options.pretty is True
        assert options.include_metadata is True
    
    def test_custom_options(self):
        """Test custom options."""
        options = ExportOptions(
            format=ExportFormat.YAML,
            pretty=False,
            compress=True,
        )
        assert options.format == ExportFormat.YAML
        assert options.pretty is False
        assert options.compress is True
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        options = ExportOptions(format=ExportFormat.CSV)
        d = options.to_dict()
        assert d['format'] == 'CSV'
        assert 'pretty' in d


class TestExportResult:
    """Tests for ExportResult dataclass."""
    
    def test_success_result(self):
        """Test successful result."""
        result = ExportResult(
            success=True,
            format=ExportFormat.JSON,
            size=1024,
            path="/path/to/file.json",
        )
        assert result.success is True
        assert "successful" in str(result)
    
    def test_failure_result(self):
        """Test failed result."""
        result = ExportResult(
            success=False,
            format=ExportFormat.JSON,
            size=0,
            error="File not found",
        )
        assert result.success is False
        assert "failed" in str(result)


class TestMemoryRegion:
    """Tests for MemoryRegion dataclass."""
    
    def test_create_region(self):
        """Test creating a memory region."""
        region = MemoryRegion(
            start=0x1000,
            end=0x2000,
            data=b'\x00' * 0x1000,
            permissions="r-x",
            name=".text",
        )
        assert region.start == 0x1000
        assert region.size == 0x1000
        assert region.permissions == "r-x"
    
    def test_to_dict_base64(self):
        """Test to_dict with base64 encoding."""
        region = MemoryRegion(
            start=0x1000,
            end=0x1100,
            data=b'\xAA\xBB\xCC\xDD',
        )
        d = region.to_dict(base64_data=True)
        assert 'data' in d
        # Verify base64 decoding works
        decoded = base64.b64decode(d['data'])
        assert decoded == b'\xAA\xBB\xCC\xDD'
    
    def test_to_dict_hex(self):
        """Test to_dict with hex encoding."""
        region = MemoryRegion(
            start=0x1000,
            end=0x1100,
            data=b'\xAA\xBB',
        )
        d = region.to_dict(base64_data=False)
        assert 'data_hex' in d
        assert d['data_hex'] == 'aabb'


class TestRegisterState:
    """Tests for RegisterState dataclass."""
    
    def test_create_state(self):
        """Test creating register state."""
        state = RegisterState(
            registers={'rax': 0x1234, 'rbx': 0x5678},
            architecture="x86_64",
        )
        assert state.registers['rax'] == 0x1234
        assert state.architecture == "x86_64"
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        state = RegisterState(
            registers={'eax': 0x100},
            architecture="x86",
        )
        d = state.to_dict()
        assert d['architecture'] == 'x86'
        assert d['registers']['eax'] == 0x100


class TestTraceEntry:
    """Tests for TraceEntry dataclass."""
    
    def test_create_entry(self):
        """Test creating trace entry."""
        entry = TraceEntry(
            address=0x1000,
            instruction="mov eax, ebx",
        )
        assert entry.address == 0x1000
        assert entry.instruction == "mov eax, ebx"
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        entry = TraceEntry(
            address=0x2000,
            instruction="call func",
            registers={'rip': 0x2000},
            timestamp=1234.5,
        )
        d = entry.to_dict()
        assert d['address'] == 0x2000
        assert d['instruction'] == "call func"
        assert 'registers' in d
        assert d['timestamp'] == 1234.5


class TestFunctionInfo:
    """Tests for FunctionInfo dataclass."""
    
    def test_create_function(self):
        """Test creating function info."""
        func = FunctionInfo(
            address=0x1000,
            name="main",
            size=256,
            signature="int main(int argc, char **argv)",
        )
        assert func.address == 0x1000
        assert func.name == "main"
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        func = FunctionInfo(
            address=0x2000,
            name="helper",
            size=64,
            xrefs_to=[0x1000, 0x1100],
        )
        d = func.to_dict()
        assert d['name'] == 'helper'
        assert len(d['xrefs_to']) == 2


class TestAnnotationEntry:
    """Tests for AnnotationEntry dataclass."""
    
    def test_create_annotation(self):
        """Test creating annotation."""
        ann = AnnotationEntry(
            address=0x1000,
            comment="Initialize variables",
        )
        assert ann.address == 0x1000
        assert ann.comment == "Initialize variables"
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        ann = AnnotationEntry(
            address=0x2000,
            comment="Loop entry point",
            repeatable=True,
        )
        d = ann.to_dict()
        assert d['address'] == 0x2000
        assert d['repeatable'] is True


# =============================================================================
# JSON Exporter Tests
# =============================================================================

class TestJSONExporter:
    """Tests for JSONExporter class."""
    
    def test_create_exporter(self):
        """Test creating exporter."""
        exporter = JSONExporter()
        assert exporter.format == ExportFormat.JSON
        assert exporter.extension == ".json"
    
    def test_export_simple_data(self):
        """Test exporting simple data."""
        exporter = JSONExporter()
        data = {'key': 'value', 'number': 42}
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        assert result.data is not None
        
        # Verify JSON is valid
        parsed = json.loads(result.data.decode('utf-8'))
        assert parsed['key'] == 'value'
    
    def test_export_pretty_format(self):
        """Test pretty formatting."""
        exporter = JSONExporter()
        data = {'a': 1, 'b': 2}
        
        pretty_options = ExportOptions(pretty=True)
        result = exporter.export(data, pretty_options)
        assert b'\n' in result.data
        
        compact_options = ExportOptions(pretty=False)
        result = exporter.export(data, compact_options)
        assert b'\n' not in result.data
    
    def test_export_with_bytes(self):
        """Test exporting data with bytes."""
        exporter = JSONExporter()
        data = {'binary': b'\x00\x01\x02\x03'}
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        
        # Bytes should be base64 encoded
        parsed = json.loads(result.data.decode('utf-8'))
        decoded = base64.b64decode(parsed['binary'])
        assert decoded == b'\x00\x01\x02\x03'


# =============================================================================
# YAML Exporter Tests
# =============================================================================

class TestYAMLExporter:
    """Tests for YAMLExporter class."""
    
    def test_create_exporter(self):
        """Test creating exporter."""
        exporter = YAMLExporter()
        assert exporter.format == ExportFormat.YAML
        assert exporter.extension == ".yaml"
    
    def test_export_simple_data(self):
        """Test exporting simple data."""
        exporter = YAMLExporter()
        data = {'name': 'test', 'value': 123}
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        assert b'name: test' in result.data
        assert b'value: 123' in result.data
    
    def test_export_nested_data(self):
        """Test exporting nested data."""
        exporter = YAMLExporter()
        data = {'outer': {'inner': 'value'}}
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        assert b'outer:' in result.data
        assert b'inner:' in result.data


# =============================================================================
# Binary Exporter Tests
# =============================================================================

class TestBinaryExporter:
    """Tests for BinaryExporter class."""
    
    def test_create_exporter(self):
        """Test creating exporter."""
        exporter = BinaryExporter()
        assert exporter.format == ExportFormat.BINARY
        assert exporter.extension == ".bin"
    
    def test_export_header(self):
        """Test export contains header."""
        exporter = BinaryExporter()
        data = {}
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        assert result.data.startswith(b'PYUDB')
    
    def test_export_memory_region(self):
        """Test exporting memory regions."""
        exporter = BinaryExporter()
        data = {
            'memory': [
                {'start': 0x1000, 'end': 0x1100, 'data': base64.b64encode(b'\x90' * 16).decode()}
            ]
        }
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        assert result.size > 0
    
    def test_export_registers(self):
        """Test exporting registers."""
        exporter = BinaryExporter()
        data = {'registers': {'rax': 0x1234, 'rbx': 0x5678}}
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True


# =============================================================================
# CSV Exporter Tests
# =============================================================================

class TestCSVExporter:
    """Tests for CSVExporter class."""
    
    def test_create_exporter(self):
        """Test creating exporter."""
        exporter = CSVExporter()
        assert exporter.format == ExportFormat.CSV
        assert exporter.extension == ".csv"
    
    def test_export_trace(self):
        """Test exporting trace entries."""
        exporter = CSVExporter()
        data = {
            'trace': [
                {'address': 0x1000, 'instruction': 'nop'},
                {'address': 0x1001, 'instruction': 'ret'},
            ]
        }
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        csv_str = result.data.decode('utf-8')
        assert 'address,instruction' in csv_str
        assert '0x1000' in csv_str
    
    def test_export_functions(self):
        """Test exporting functions."""
        exporter = CSVExporter()
        data = {
            'functions': [
                {'address': 0x1000, 'name': 'main', 'size': 256, 'signature': 'int main()'},
            ]
        }
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        csv_str = result.data.decode('utf-8')
        assert 'address,name,size' in csv_str
    
    def test_escape_special_chars(self):
        """Test escaping special characters."""
        exporter = CSVExporter()
        data = {
            'annotations': [
                {'address': 0x1000, 'comment': 'Contains, comma'},
            ]
        }
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        # Comma-containing value should be quoted
        assert b'"Contains, comma"' in result.data


# =============================================================================
# XML Exporter Tests
# =============================================================================

class TestXMLExporter:
    """Tests for XMLExporter class."""
    
    def test_create_exporter(self):
        """Test creating exporter."""
        exporter = XMLExporter()
        assert exporter.format == ExportFormat.XML
        assert exporter.extension == ".xml"
    
    def test_export_simple_data(self):
        """Test exporting simple data."""
        exporter = XMLExporter()
        data = {'name': 'test', 'value': 42}
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        xml_str = result.data.decode('utf-8')
        assert '<?xml version="1.0"' in xml_str
        assert '<pyunidbg>' in xml_str
        assert '<name>test</name>' in xml_str
    
    def test_escape_xml_chars(self):
        """Test escaping XML special characters."""
        exporter = XMLExporter()
        data = {'text': 'a < b & c > d'}
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        xml_str = result.data.decode('utf-8')
        assert '&lt;' in xml_str
        assert '&amp;' in xml_str
        assert '&gt;' in xml_str


# =============================================================================
# Markdown Exporter Tests
# =============================================================================

class TestMarkdownExporter:
    """Tests for MarkdownExporter class."""
    
    def test_create_exporter(self):
        """Test creating exporter."""
        exporter = MarkdownExporter()
        assert exporter.format == ExportFormat.MARKDOWN
        assert exporter.extension == ".md"
    
    def test_export_with_title(self):
        """Test exporting with title."""
        exporter = MarkdownExporter()
        data = {'title': 'Analysis Report'}
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        md_str = result.data.decode('utf-8')
        assert '# Analysis Report' in md_str
    
    def test_export_functions(self):
        """Test exporting functions."""
        exporter = MarkdownExporter()
        data = {
            'title': 'Report',
            'functions': [
                {'name': 'main', 'address': 0x1000, 'signature': 'int main()'},
            ]
        }
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        md_str = result.data.decode('utf-8')
        assert '## Functions' in md_str
        assert 'main' in md_str
    
    def test_export_memory_table(self):
        """Test exporting memory as table."""
        exporter = MarkdownExporter()
        data = {
            'title': 'Report',
            'memory': [
                {'start': 0x1000, 'end': 0x2000, 'size': 0x1000, 'permissions': 'rwx', 'name': '.text'},
            ]
        }
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        md_str = result.data.decode('utf-8')
        assert '## Memory Regions' in md_str
        assert '| Start |' in md_str


# =============================================================================
# IDA Script Exporter Tests
# =============================================================================

class TestIDAScriptExporter:
    """Tests for IDAScriptExporter class."""
    
    def test_create_exporter(self):
        """Test creating exporter."""
        exporter = IDAScriptExporter()
        assert exporter.format == ExportFormat.IDA_SCRIPT
        assert exporter.extension == ".py"
    
    def test_export_functions(self):
        """Test exporting function renames."""
        exporter = IDAScriptExporter()
        data = {
            'functions': [
                {'address': 0x1000, 'name': 'decrypt_data'},
            ]
        }
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        script = result.data.decode('utf-8')
        assert 'import idc' in script
        assert 'ida_name.set_name' in script
        assert '0x1000' in script
    
    def test_export_comments(self):
        """Test exporting comments."""
        exporter = IDAScriptExporter()
        data = {
            'annotations': [
                {'address': 0x2000, 'comment': 'Entry point', 'repeatable': False},
            ]
        }
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        script = result.data.decode('utf-8')
        assert 'idc.set_cmt' in script


# =============================================================================
# Ghidra Script Exporter Tests
# =============================================================================

class TestGhidraScriptExporter:
    """Tests for GhidraScriptExporter class."""
    
    def test_create_exporter(self):
        """Test creating exporter."""
        exporter = GhidraScriptExporter()
        assert exporter.format == ExportFormat.GHIDRA_SCRIPT
        assert exporter.extension == ".py"
    
    def test_export_functions(self):
        """Test exporting function renames."""
        exporter = GhidraScriptExporter()
        data = {
            'functions': [
                {'address': 0x1000, 'name': 'process_data'},
            ]
        }
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        script = result.data.decode('utf-8')
        assert '@category PyUniDbg' in script
        assert 'SourceType' in script


# =============================================================================
# Text Exporter Tests
# =============================================================================

class TestTextExporter:
    """Tests for TextExporter class."""
    
    def test_create_exporter(self):
        """Test creating exporter."""
        exporter = TextExporter()
        assert exporter.format == ExportFormat.TEXT
        assert exporter.extension == ".txt"
    
    def test_export_simple_data(self):
        """Test exporting simple data."""
        exporter = TextExporter()
        data = {'key': 'value', 'number': 42}
        options = ExportOptions()
        
        result = exporter.export(data, options)
        assert result.success is True
        text = result.data.decode('utf-8')
        assert 'key: value' in text
        assert 'number: 42' in text


# =============================================================================
# Export Manager Tests
# =============================================================================

class TestExportManager:
    """Tests for ExportManager class."""
    
    def test_create_manager(self):
        """Test creating manager."""
        manager = ExportManager()
        assert manager is not None
    
    def test_get_exporter(self):
        """Test getting exporter by format."""
        manager = ExportManager()
        
        json_exporter = manager.get_exporter(ExportFormat.JSON)
        assert json_exporter is not None
        assert json_exporter.format == ExportFormat.JSON
    
    def test_get_supported_formats(self):
        """Test getting supported formats."""
        manager = ExportManager()
        formats = manager.get_supported_formats()
        
        assert ExportFormat.JSON in formats
        assert ExportFormat.YAML in formats
        assert ExportFormat.BINARY in formats
    
    def test_export_json(self):
        """Test exporting as JSON."""
        manager = ExportManager()
        data = {'test': 'data'}
        options = ExportOptions(format=ExportFormat.JSON)
        
        result = manager.export(data, options)
        assert result.success is True
    
    def test_export_yaml(self):
        """Test exporting as YAML."""
        manager = ExportManager()
        data = {'test': 'data'}
        options = ExportOptions(format=ExportFormat.YAML)
        
        result = manager.export(data, options)
        assert result.success is True
    
    def test_export_default_options(self):
        """Test exporting with default options."""
        manager = ExportManager()
        data = {'key': 'value'}
        
        result = manager.export(data)
        assert result.success is True
        # Default is JSON
        parsed = json.loads(result.data.decode('utf-8'))
        assert parsed['key'] == 'value'
    
    def test_get_extension(self):
        """Test getting file extension."""
        manager = ExportManager()
        
        assert manager.get_extension(ExportFormat.JSON) == ".json"
        assert manager.get_extension(ExportFormat.YAML) == ".yaml"
        assert manager.get_extension(ExportFormat.CSV) == ".csv"


# =============================================================================
# Helper Function Tests
# =============================================================================

class TestHelperFunctions:
    """Tests for helper functions."""
    
    def test_create_export_manager(self):
        """Test create_export_manager helper."""
        manager = create_export_manager()
        assert isinstance(manager, ExportManager)
    
    def test_quick_export_json(self):
        """Test quick_export with JSON."""
        data = {'quick': 'test'}
        result = quick_export(data, ExportFormat.JSON)
        assert result.success is True
    
    def test_quick_export_yaml(self):
        """Test quick_export with YAML."""
        data = {'quick': 'yaml'}
        result = quick_export(data, ExportFormat.YAML)
        assert result.success is True
    
    def test_export_memory_dump(self):
        """Test export_memory_dump helper."""
        regions = [
            MemoryRegion(0x1000, 0x2000, b'\x00' * 16),
        ]
        result = export_memory_dump(regions, ExportFormat.JSON)
        assert result.success is True
    
    def test_export_trace(self):
        """Test export_trace helper."""
        entries = [
            TraceEntry(0x1000, "nop"),
            TraceEntry(0x1001, "ret"),
        ]
        result = export_trace(entries, ExportFormat.JSON)
        assert result.success is True
        
        # Verify trace data
        parsed = json.loads(result.data.decode('utf-8'))
        assert len(parsed['trace']) == 2


# =============================================================================
# Integration Tests
# =============================================================================

class TestExportIntegration:
    """Integration tests for export functionality."""
    
    def test_full_export_workflow(self):
        """Test full export workflow."""
        manager = create_export_manager()
        
        # Prepare comprehensive data
        data = {
            'title': 'Analysis Report',
            'metadata': {
                'binary': 'test.exe',
                'arch': 'x86_64',
            },
            'functions': [
                {'address': 0x1000, 'name': 'main', 'size': 256, 'signature': 'int main()'},
                {'address': 0x2000, 'name': 'helper', 'size': 64, 'signature': 'void helper()'},
            ],
            'annotations': [
                {'address': 0x1000, 'comment': 'Entry point'},
                {'address': 0x1050, 'comment': 'Loop start'},
            ],
            'trace': [
                {'address': 0x1000, 'instruction': 'push rbp'},
                {'address': 0x1001, 'instruction': 'mov rbp, rsp'},
            ],
        }
        
        # Export to multiple formats
        for format in [ExportFormat.JSON, ExportFormat.YAML, 
                       ExportFormat.MARKDOWN, ExportFormat.TEXT]:
            options = ExportOptions(format=format)
            result = manager.export(data, options)
            assert result.success is True, f"Failed for format {format.name}"
    
    def test_multi_format_consistency(self):
        """Test consistency across formats."""
        manager = create_export_manager()
        data = {
            'functions': [
                {'address': 0x1000, 'name': 'test_func', 'size': 100, 'signature': ''},
            ]
        }
        
        # Export to JSON
        json_result = manager.export(data, ExportOptions(format=ExportFormat.JSON))
        json_data = json.loads(json_result.data.decode('utf-8'))
        
        # Verify data consistency
        assert len(json_data['functions']) == 1
        assert json_data['functions'][0]['name'] == 'test_func'
    
    def test_script_generation(self):
        """Test IDA/Ghidra script generation."""
        manager = create_export_manager()
        
        data = {
            'functions': [
                {'address': 0x401000, 'name': 'malware_main'},
            ],
            'annotations': [
                {'address': 0x401000, 'comment': 'Malware entry', 'repeatable': True},
            ],
        }
        
        # IDA script
        ida_result = manager.export(data, ExportOptions(format=ExportFormat.IDA_SCRIPT))
        assert ida_result.success is True
        ida_script = ida_result.data.decode('utf-8')
        assert 'malware_main' in ida_script
        
        # Ghidra script
        ghidra_result = manager.export(data, ExportOptions(format=ExportFormat.GHIDRA_SCRIPT))
        assert ghidra_result.success is True
        ghidra_script = ghidra_result.data.decode('utf-8')
        assert 'malware_main' in ghidra_script


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
