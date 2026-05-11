"""Tests for the reports module."""

import pytest
import json
import tempfile
from pathlib import Path
from datetime import datetime

from pyunidbg.reports import (
    # Core classes
    Report,
    ReportSection,
    ReportGenerator,
    ReportBuilder,
    # Section types
    ExecutionSection,
    MemorySection,
    RegisterSection,
    CallTraceSection,
    HookSection,
    LibrarySection,
    SymbolSection,
    CustomSection,
    # Data classes
    ExecutionEvent,
    MemoryRegion,
    RegisterSnapshot,
    FunctionCall,
    HookEvent,
    LibraryInfo,
    SymbolInfo,
    # Enums
    ReportFormat,
    EventType,
    # Templates
    HTMLTemplate,
)


# =============================================================================
# Data Class Tests
# =============================================================================

class TestExecutionEvent:
    """Tests for ExecutionEvent dataclass."""
    
    def test_create_event(self):
        """Test creating an execution event."""
        event = ExecutionEvent(
            event_type=EventType.INSTRUCTION,
            address=0x1000,
            timestamp=1234567890.0,
            instruction="mov eax, ebx",
            registers={"eax": 0, "ebx": 0x42},
        )
        
        assert event.event_type == EventType.INSTRUCTION
        assert event.address == 0x1000
        assert event.instruction == "mov eax, ebx"
    
    def test_to_dict(self):
        """Test event to dict conversion."""
        event = ExecutionEvent(
            event_type=EventType.MEMORY_READ,
            address=0x2000,
            timestamp=0.0,
            details={"size": 4},
        )
        
        d = event.to_dict()
        
        assert d["event_type"] == "memory_read"
        assert d["address"] == "0x2000"
        assert d["details"]["size"] == 4
    
    def test_registers_hex_conversion(self):
        """Test register values are converted to hex."""
        event = ExecutionEvent(
            event_type=EventType.INSTRUCTION,
            address=0,
            timestamp=0,
            registers={"rax": 0xdeadbeef, "rbx": 0x1234},
        )
        
        d = event.to_dict()
        
        assert d["registers"]["rax"] == "0xdeadbeef"
        assert d["registers"]["rbx"] == "0x1234"


class TestMemoryRegion:
    """Tests for MemoryRegion dataclass."""
    
    def test_create_region(self):
        """Test creating a memory region."""
        region = MemoryRegion(
            start=0x1000,
            end=0x2000,
            size=0x1000,
            permissions="rwx",
            name="code",
            module="libtest.so",
        )
        
        assert region.start == 0x1000
        assert region.end == 0x2000
        assert region.permissions == "rwx"
    
    def test_to_dict(self):
        """Test region to dict conversion."""
        region = MemoryRegion(
            start=0x1000,
            end=0x2000,
            size=0x1000,
            permissions="r--",
        )
        
        d = region.to_dict()
        
        assert d["start"] == "0x1000"
        assert d["end"] == "0x2000"
        assert d["size"] == 0x1000
        assert "size_formatted" in d
    
    def test_format_size(self):
        """Test size formatting."""
        assert MemoryRegion._format_size(512) == "512.0 B"
        assert MemoryRegion._format_size(1024) == "1.0 KB"
        assert MemoryRegion._format_size(1048576) == "1.0 MB"
        assert MemoryRegion._format_size(1073741824) == "1.0 GB"
    
    def test_data_preview(self):
        """Test data preview truncation."""
        region = MemoryRegion(
            start=0,
            end=100,
            size=100,
            permissions="r--",
            data_preview=b"\x00\x01\x02\x03" * 50,
        )
        
        d = region.to_dict()
        
        assert d["data_preview"].endswith("...")
        assert len(d["data_preview"]) <= 68  # 64 hex chars + "..."


class TestRegisterSnapshot:
    """Tests for RegisterSnapshot dataclass."""
    
    def test_create_snapshot(self):
        """Test creating a snapshot."""
        snapshot = RegisterSnapshot(
            timestamp=0.0,
            address=0x1000,
            registers={"rax": 0, "rbx": 1},
            context="at breakpoint",
        )
        
        assert snapshot.address == 0x1000
        assert snapshot.context == "at breakpoint"
    
    def test_to_dict(self):
        """Test snapshot to dict conversion."""
        snapshot = RegisterSnapshot(
            timestamp=123.456,
            address=0xdead,
            registers={"pc": 0x1000},
        )
        
        d = snapshot.to_dict()
        
        assert d["address"] == "0xdead"
        assert d["registers"]["pc"] == "0x1000"


class TestFunctionCall:
    """Tests for FunctionCall dataclass."""
    
    def test_create_call(self):
        """Test creating a function call."""
        call = FunctionCall(
            name="malloc",
            address=0x1000,
            args=[0x100],
            return_value=0x7fff0000,
            caller=0x2000,
        )
        
        assert call.name == "malloc"
        assert call.args == [0x100]
        assert call.return_value == 0x7fff0000
    
    def test_to_dict(self):
        """Test call to dict conversion."""
        call = FunctionCall(
            name="test",
            address=0x1000,
            args=[1, 2, "hello"],
            duration=0.005,
        )
        
        d = call.to_dict()
        
        assert d["name"] == "test"
        assert d["args"] == ["0x1", "0x2", "hello"]
        assert d["duration_ms"] == 5.0
    
    def test_none_return_value(self):
        """Test with no return value."""
        call = FunctionCall(name="void_fn", address=0, args=[])
        d = call.to_dict()
        
        assert d["return_value"] is None


class TestHookEvent:
    """Tests for HookEvent dataclass."""
    
    def test_create_hook_event(self):
        """Test creating a hook event."""
        event = HookEvent(
            hook_name="my_hook",
            hook_type="code",
            address=0x1000,
            timestamp=0.0,
            data={"extra": "info"},
        )
        
        assert event.hook_name == "my_hook"
        assert event.data["extra"] == "info"
    
    def test_to_dict(self):
        """Test hook event to dict conversion."""
        event = HookEvent(
            hook_name="hook1",
            hook_type="memory",
            address=0xbeef,
            timestamp=100.0,
        )
        
        d = event.to_dict()
        
        assert d["hook_name"] == "hook1"
        assert d["address"] == "0xbeef"


class TestLibraryInfo:
    """Tests for LibraryInfo dataclass."""
    
    def test_create_library_info(self):
        """Test creating library info."""
        lib = LibraryInfo(
            name="libc.so.6",
            path="/lib/x86_64-linux-gnu/libc.so.6",
            base_address=0x7fff00000000,
            size=0x200000,
            load_time=0.0,
            symbols_count=1000,
            dependencies=["ld-linux.so"],
        )
        
        assert lib.name == "libc.so.6"
        assert lib.symbols_count == 1000
    
    def test_to_dict(self):
        """Test library info to dict conversion."""
        lib = LibraryInfo(
            name="test.so",
            path="/test.so",
            base_address=0x1000,
            size=0x1000,
            load_time=0.0,
        )
        
        d = lib.to_dict()
        
        assert d["name"] == "test.so"
        assert d["base_address"] == "0x1000"
        assert "size_formatted" in d


class TestSymbolInfo:
    """Tests for SymbolInfo dataclass."""
    
    def test_create_symbol_info(self):
        """Test creating symbol info."""
        sym = SymbolInfo(
            name="printf",
            address=0x1000,
            symbol_type="FUNC",
            library="libc.so",
        )
        
        assert sym.name == "printf"
        assert sym.symbol_type == "FUNC"
    
    def test_to_dict(self):
        """Test symbol info to dict conversion."""
        sym = SymbolInfo(
            name="_start",
            address=0x2000,
            symbol_type="NOTYPE",
        )
        
        d = sym.to_dict()
        
        assert d["name"] == "_start"
        assert d["type"] == "NOTYPE"
        assert d["library"] is None


# =============================================================================
# Section Tests
# =============================================================================

class TestExecutionSection:
    """Tests for ExecutionSection."""
    
    @pytest.fixture
    def section(self):
        """Create a test section."""
        section = ExecutionSection("Test Exec", "Test execution trace")
        section.add_event(ExecutionEvent(
            event_type=EventType.INSTRUCTION,
            address=0x1000,
            timestamp=0.0,
            instruction="nop",
        ))
        section.add_event(ExecutionEvent(
            event_type=EventType.MEMORY_WRITE,
            address=0x2000,
            timestamp=1.0,
            details={"value": 0x42},
        ))
        return section
    
    def test_add_event(self, section):
        """Test adding events."""
        assert len(section.events) == 2
    
    def test_to_dict(self, section):
        """Test to dict conversion."""
        d = section.to_dict()
        
        assert d["section_type"] == "execution"
        assert d["title"] == "Test Exec"
        assert d["event_count"] == 2
        assert len(d["events"]) == 2
    
    def test_to_html(self, section):
        """Test HTML output."""
        html = section.to_html()
        
        assert "Test Exec" in html
        assert "0x1000" in html
        assert "instruction" in html
        assert "table" in html
    
    def test_to_markdown(self, section):
        """Test Markdown output."""
        md = section.to_markdown()
        
        assert "## Test Exec" in md
        assert "| Address |" in md
        assert "`0x1000`" in md
    
    def test_to_text(self, section):
        """Test plain text output."""
        text = section.to_text()
        
        assert "Test Exec" in text
        assert "0x1000" in text


class TestMemorySection:
    """Tests for MemorySection."""
    
    @pytest.fixture
    def section(self):
        """Create a test section."""
        section = MemorySection("Memory", "Memory map")
        section.add_region(MemoryRegion(
            start=0x1000, end=0x2000, size=0x1000,
            permissions="rwx", name="code",
        ))
        section.add_region(MemoryRegion(
            start=0x3000, end=0x4000, size=0x1000,
            permissions="r--", name="data",
        ))
        return section
    
    def test_to_dict(self, section):
        """Test to dict conversion."""
        d = section.to_dict()
        
        assert d["section_type"] == "memory"
        assert d["region_count"] == 2
        assert d["total_size"] == 0x2000
    
    def test_to_html(self, section):
        """Test HTML output."""
        html = section.to_html()
        
        assert "Memory" in html
        assert "rwx" in html
        assert "code" in html
    
    def test_to_markdown(self, section):
        """Test Markdown output."""
        md = section.to_markdown()
        
        assert "## Memory" in md
        assert "| Start |" in md


class TestRegisterSection:
    """Tests for RegisterSection."""
    
    @pytest.fixture
    def section(self):
        """Create a test section."""
        section = RegisterSection("Registers", "CPU state")
        section.add_snapshot(RegisterSnapshot(
            timestamp=0.0,
            address=0x1000,
            registers={"rax": 0x100, "rbx": 0x200},
            context="entry",
        ))
        return section
    
    def test_to_dict(self, section):
        """Test to dict conversion."""
        d = section.to_dict()
        
        assert d["section_type"] == "registers"
        assert d["snapshot_count"] == 1
    
    def test_to_html(self, section):
        """Test HTML output."""
        html = section.to_html()
        
        assert "Registers" in html
        assert "rax" in html
        assert "0x100" in html


class TestCallTraceSection:
    """Tests for CallTraceSection."""
    
    @pytest.fixture
    def section(self):
        """Create a test section."""
        section = CallTraceSection("Calls", "Function calls")
        section.add_call(FunctionCall(
            name="malloc",
            address=0x1000,
            args=[256],
            return_value=0x7fff0000,
        ))
        return section
    
    def test_to_dict(self, section):
        """Test to dict conversion."""
        d = section.to_dict()
        
        assert d["section_type"] == "call_trace"
        assert d["call_count"] == 1
    
    def test_to_html(self, section):
        """Test HTML output."""
        html = section.to_html()
        
        assert "malloc" in html
        assert "0x100" in html  # arg


class TestHookSection:
    """Tests for HookSection."""
    
    @pytest.fixture
    def section(self):
        """Create a test section."""
        section = HookSection("Hooks", "Hook events")
        section.add_event(HookEvent(
            hook_name="code_hook",
            hook_type="UC_HOOK_CODE",
            address=0x1000,
            timestamp=0.0,
        ))
        return section
    
    def test_to_dict(self, section):
        """Test to dict conversion."""
        d = section.to_dict()
        
        assert d["section_type"] == "hooks"
        assert d["event_count"] == 1
    
    def test_to_html(self, section):
        """Test HTML output."""
        html = section.to_html()
        
        assert "code_hook" in html


class TestLibrarySection:
    """Tests for LibrarySection."""
    
    @pytest.fixture
    def section(self):
        """Create a test section."""
        section = LibrarySection("Libraries", "Loaded libs")
        section.add_library(LibraryInfo(
            name="libc.so",
            path="/lib/libc.so",
            base_address=0x7fff00000000,
            size=0x200000,
            load_time=0.0,
            symbols_count=500,
            dependencies=["ld.so"],
        ))
        return section
    
    def test_to_dict(self, section):
        """Test to dict conversion."""
        d = section.to_dict()
        
        assert d["section_type"] == "libraries"
        assert d["library_count"] == 1
    
    def test_to_html(self, section):
        """Test HTML output."""
        html = section.to_html()
        
        assert "libc.so" in html
        assert "500" in html  # symbols


class TestSymbolSection:
    """Tests for SymbolSection."""
    
    @pytest.fixture
    def section(self):
        """Create a test section."""
        section = SymbolSection("Symbols", "Exported symbols")
        section.add_symbol(SymbolInfo(
            name="main",
            address=0x1000,
            symbol_type="FUNC",
            library="app",
        ))
        section.add_symbol(SymbolInfo(
            name="global_var",
            address=0x3000,
            symbol_type="OBJECT",
            library="app",
        ))
        return section
    
    def test_to_dict(self, section):
        """Test to dict conversion."""
        d = section.to_dict()
        
        assert d["section_type"] == "symbols"
        assert d["symbol_count"] == 2
        assert d["by_type"]["FUNC"] == 1
        assert d["by_type"]["OBJECT"] == 1
    
    def test_to_html(self, section):
        """Test HTML output."""
        html = section.to_html()
        
        assert "main" in html
        assert "FUNC" in html


class TestCustomSection:
    """Tests for CustomSection."""
    
    def test_simple_data(self):
        """Test with simple data."""
        section = CustomSection(
            title="Custom",
            description="Custom data",
            data={"key": "value", "number": 42},
        )
        
        d = section.to_dict()
        
        assert d["section_type"] == "custom"
        assert d["data"]["key"] == "value"
    
    def test_nested_data(self):
        """Test with nested data."""
        section = CustomSection(
            title="Nested",
            data={
                "level1": {
                    "level2": {
                        "value": 123,
                    }
                },
                "list": [1, 2, 3],
            },
        )
        
        html = section.to_html()
        assert "level1" in html
        
        md = section.to_markdown()
        assert "level1" in md
    
    def test_set_data(self):
        """Test setting data after creation."""
        section = CustomSection(title="Test")
        section.set_data("key1", "value1")
        section.set_data("key2", 42)
        
        assert section.data["key1"] == "value1"
        assert section.data["key2"] == 42
    
    def test_hex_addresses(self):
        """Test large integers are shown as hex."""
        section = CustomSection(
            title="Addresses",
            data={"addr": 0x7fff00001000},
        )
        
        html = section.to_html()
        assert "0x7fff00001000" in html


# =============================================================================
# Report Tests
# =============================================================================

class TestReport:
    """Tests for Report class."""
    
    @pytest.fixture
    def report(self):
        """Create a test report."""
        report = Report(
            title="Test Report",
            description="A test report",
            metadata={"version": "1.0"},
        )
        
        exec_section = ExecutionSection("Execution")
        exec_section.add_event(ExecutionEvent(
            event_type=EventType.INSTRUCTION,
            address=0x1000,
            timestamp=0.0,
            instruction="ret",
        ))
        report.add_section(exec_section)
        
        mem_section = MemorySection("Memory")
        mem_section.add_region(MemoryRegion(
            start=0x1000, end=0x2000, size=0x1000,
            permissions="rwx",
        ))
        report.add_section(mem_section)
        
        return report
    
    def test_add_section(self, report):
        """Test adding sections."""
        assert len(report.sections) == 2
    
    def test_to_json(self, report):
        """Test JSON export."""
        json_str = report.to_json()
        data = json.loads(json_str)
        
        assert data["title"] == "Test Report"
        assert len(data["sections"]) == 2
        assert data["metadata"]["version"] == "1.0"
    
    def test_to_html(self, report):
        """Test HTML export."""
        html = report.to_html()
        
        assert "<!DOCTYPE html>" in html
        assert "Test Report" in html
        assert "Execution" in html
        assert "Memory" in html
        assert "Contents" in html  # TOC
    
    def test_to_markdown(self, report):
        """Test Markdown export."""
        md = report.to_markdown()
        
        assert "# Test Report" in md
        assert "## Execution" in md
        assert "## Memory" in md
    
    def test_to_text(self, report):
        """Test plain text export."""
        text = report.to_text()
        
        assert "Test Report" in text
        assert "Execution" in text
    
    def test_save_json(self, report):
        """Test saving as JSON."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "report.json"
            saved = report.save(path)
            
            assert saved.exists()
            data = json.loads(saved.read_text())
            assert data["title"] == "Test Report"
    
    def test_save_html(self, report):
        """Test saving as HTML."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "report.html"
            saved = report.save(path)
            
            assert saved.exists()
            content = saved.read_text()
            assert "<!DOCTYPE html>" in content
    
    def test_save_markdown(self, report):
        """Test saving as Markdown."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "report.md"
            saved = report.save(path)
            
            assert saved.exists()
            content = saved.read_text()
            assert "# Test Report" in content
    
    def test_save_text(self, report):
        """Test saving as text."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "report.txt"
            saved = report.save(path)
            
            assert saved.exists()
    
    def test_save_explicit_format(self, report):
        """Test saving with explicit format override."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Save as JSON but with .txt extension
            path = Path(tmpdir) / "report.txt"
            saved = report.save(path, format=ReportFormat.JSON)
            
            content = saved.read_text()
            data = json.loads(content)  # Should be valid JSON
            assert data["title"] == "Test Report"
    
    def test_save_creates_parent_dirs(self, report):
        """Test that save creates parent directories."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "deep" / "nested" / "report.json"
            saved = report.save(path)
            
            assert saved.exists()


# =============================================================================
# Report Builder Tests
# =============================================================================

class TestReportBuilder:
    """Tests for ReportBuilder."""
    
    def test_basic_build(self):
        """Test basic report building."""
        report = (
            ReportBuilder("My Report")
            .description("A description")
            .metadata("author", "test")
            .build()
        )
        
        assert report.title == "My Report"
        assert report.description == "A description"
        assert report.metadata["author"] == "test"
    
    def test_add_sections_directly(self):
        """Test adding sections directly."""
        exec_section = ExecutionSection("Exec")
        
        report = (
            ReportBuilder("Report")
            .add_section(exec_section)
            .build()
        )
        
        assert len(report.sections) == 1
    
    def test_execution_section_builder(self):
        """Test execution section builder."""
        report = (
            ReportBuilder("Report")
            .execution_section("Execution Trace", "Traced instructions")
                .instruction(0x1000, "mov eax, 1")
                .instruction(0x1005, "ret")
                .add_event(EventType.SYSCALL, 0x1002, syscall="exit")
            .end()
            .build()
        )
        
        assert len(report.sections) == 1
        section = report.sections[0]
        assert len(section.events) == 3
    
    def test_memory_section_builder(self):
        """Test memory section builder."""
        report = (
            ReportBuilder("Report")
            .memory_section("Memory Map")
                .add_region(0x1000, 0x2000, "rwx", "code")
                .add_region(0x3000, 0x4000, "r--", "data")
            .end()
            .build()
        )
        
        section = report.sections[0]
        assert len(section.regions) == 2
    
    def test_register_section_builder(self):
        """Test register section builder."""
        report = (
            ReportBuilder("Report")
            .register_section("CPU State")
                .add_snapshot(0x1000, {"rax": 1, "rbx": 2}, "entry")
            .end()
            .build()
        )
        
        section = report.sections[0]
        assert len(section.snapshots) == 1
    
    def test_call_trace_builder(self):
        """Test call trace section builder."""
        report = (
            ReportBuilder("Report")
            .call_trace_section("Calls")
                .add_call("malloc", 0x1000, [256], 0x7fff0000)
                .add_call("free", 0x2000, [0x7fff0000])
            .end()
            .build()
        )
        
        section = report.sections[0]
        assert len(section.calls) == 2
    
    def test_hook_section_builder(self):
        """Test hook section builder."""
        report = (
            ReportBuilder("Report")
            .hook_section("Hooks")
                .add_event("hook1", "code", 0x1000, count=5)
            .end()
            .build()
        )
        
        section = report.sections[0]
        assert len(section.events) == 1
        assert section.events[0].data["count"] == 5
    
    def test_library_section_builder(self):
        """Test library section builder."""
        report = (
            ReportBuilder("Report")
            .library_section("Libraries")
                .add_library("libc.so", "/lib/libc.so", 0x7fff00000000, 0x200000,
                            symbols_count=1000, dependencies=["ld.so"])
            .end()
            .build()
        )
        
        section = report.sections[0]
        assert len(section.libraries) == 1
    
    def test_symbol_section_builder(self):
        """Test symbol section builder."""
        report = (
            ReportBuilder("Report")
            .symbol_section("Symbols")
                .add_symbol("main", 0x1000, "FUNC", "app")
                .add_symbol("data", 0x3000, "OBJECT")
            .end()
            .build()
        )
        
        section = report.sections[0]
        assert len(section.symbols) == 2
    
    def test_custom_section(self):
        """Test custom section builder."""
        report = (
            ReportBuilder("Report")
            .custom_section("Custom Data", data={"key": "value"})
            .build()
        )
        
        section = report.sections[0]
        assert section.data["key"] == "value"
    
    def test_multiple_sections(self):
        """Test building multiple sections."""
        report = (
            ReportBuilder("Full Report")
            .description("Complete debug report")
            .metadata("arch", "x86_64")
            .execution_section()
                .instruction(0x1000, "nop")
            .end()
            .memory_section()
                .add_region(0x1000, 0x2000, "rwx")
            .end()
            .register_section()
                .add_snapshot(0x1000, {"rip": 0x1000})
            .end()
            .call_trace_section()
                .add_call("test", 0x1000, [])
            .end()
            .build()
        )
        
        assert len(report.sections) == 4


# =============================================================================
# Report Generator Tests
# =============================================================================

class TestReportGenerator:
    """Tests for ReportGenerator."""
    
    @pytest.fixture
    def generator(self):
        """Create a generator."""
        return ReportGenerator()
    
    def test_recording_toggle(self, generator):
        """Test start/stop recording."""
        assert generator._recording is False
        
        generator.start_recording()
        assert generator._recording is True
        
        generator.stop_recording()
        assert generator._recording is False
    
    def test_record_instruction(self, generator):
        """Test recording instructions."""
        generator.start_recording()
        generator.record_instruction(0x1000, "mov eax, 1", {"eax": 0})
        generator.record_instruction(0x1005, "ret")
        
        assert len(generator._execution_events) == 2
    
    def test_record_when_not_recording(self, generator):
        """Test that recording is ignored when not active."""
        generator.record_instruction(0x1000, "nop")
        
        assert len(generator._execution_events) == 0
    
    def test_record_memory_access(self, generator):
        """Test recording memory accesses."""
        generator.start_recording()
        generator.record_memory_access(0x2000, 4, is_write=False, value=0x42)
        generator.record_memory_access(0x3000, 8, is_write=True, value=0xdead)
        
        assert len(generator._execution_events) == 2
        assert generator._execution_events[0].event_type == EventType.MEMORY_READ
        assert generator._execution_events[1].event_type == EventType.MEMORY_WRITE
    
    def test_record_function_call(self, generator):
        """Test recording function calls."""
        generator.start_recording()
        generator.record_function_call("malloc", 0x1000, [256], caller=0x2000)
        
        assert len(generator._function_calls) == 1
        assert generator._function_calls[0].name == "malloc"
    
    def test_record_hook_trigger(self, generator):
        """Test recording hook triggers."""
        generator.start_recording()
        generator.record_hook_trigger("my_hook", "code", 0x1000, extra="data")
        
        assert len(generator._hook_events) == 1
        assert generator._hook_events[0].data["extra"] == "data"
    
    def test_snapshot_registers(self, generator):
        """Test taking register snapshots (always works)."""
        # Snapshots work even without recording
        generator.snapshot_registers(0x1000, {"rax": 1, "rbx": 2}, "test context")
        
        assert len(generator._register_snapshots) == 1
        assert generator._register_snapshots[0].context == "test context"
    
    def test_generate_report(self, generator):
        """Test generating a report."""
        generator.start_recording()
        generator.record_instruction(0x1000, "nop")
        generator.record_function_call("test", 0x1000, [])
        generator.record_hook_trigger("hook", "code", 0x1000)
        generator.snapshot_registers(0x1000, {"rax": 0})
        
        report = generator.generate_report("Test Report")
        
        assert report.title == "Test Report"
        assert len(report.sections) > 0
    
    def test_generate_report_empty(self, generator):
        """Test generating report with no data."""
        report = generator.generate_report()
        
        assert len(report.sections) == 0
    
    def test_generate_report_selective(self, generator):
        """Test selective section inclusion."""
        generator.start_recording()
        generator.record_instruction(0x1000, "nop")
        generator.record_function_call("test", 0x1000, [])
        
        report = generator.generate_report(
            include_execution=True,
            include_calls=False,
        )
        
        section_types = [s.to_dict()["section_type"] for s in report.sections]
        assert "execution" in section_types
        assert "call_trace" not in section_types
    
    def test_clear(self, generator):
        """Test clearing recorded data."""
        generator.start_recording()
        generator.record_instruction(0x1000, "nop")
        generator.record_function_call("test", 0x1000, [])
        generator.record_hook_trigger("hook", "code", 0x1000)
        generator.snapshot_registers(0x1000, {"rax": 0})
        
        generator.clear()
        
        assert len(generator._execution_events) == 0
        assert len(generator._function_calls) == 0
        assert len(generator._hook_events) == 0
        assert len(generator._register_snapshots) == 0


# =============================================================================
# HTML Template Tests
# =============================================================================

class TestHTMLTemplate:
    """Tests for HTMLTemplate."""
    
    def test_wrap_basic(self):
        """Test basic wrapping."""
        html = HTMLTemplate.wrap("Test Title", "<p>Content</p>")
        
        assert "<!DOCTYPE html>" in html
        assert "<title>Test Title</title>" in html
        assert "<p>Content</p>" in html
    
    def test_wrap_with_metadata(self):
        """Test wrapping with metadata."""
        html = HTMLTemplate.wrap(
            "Title",
            "<p>Content</p>",
            metadata={"Author": "Test", "Version": "1.0"},
        )
        
        assert "Author" in html
        assert "Test" in html
        assert "Version" in html
    
    def test_wrap_custom_css(self):
        """Test with custom CSS."""
        custom_css = "body { background: red; }"
        html = HTMLTemplate.wrap("Title", "<p>Test</p>", custom_css=custom_css)
        
        assert "background: red" in html
    
    def test_html_escaping(self):
        """Test that content is properly escaped."""
        html = HTMLTemplate.wrap(
            "<script>alert('xss')</script>",
            "<p>Safe content</p>",
        )
        
        assert "&lt;script&gt;" in html
        # Content is passed as-is (trusted)
        assert "<p>Safe content</p>" in html


# =============================================================================
# Enum Tests
# =============================================================================

class TestEnums:
    """Tests for enum values."""
    
    def test_report_format_values(self):
        """Test ReportFormat enum."""
        assert ReportFormat.JSON
        assert ReportFormat.HTML
        assert ReportFormat.MARKDOWN
        assert ReportFormat.TEXT
    
    def test_event_type_values(self):
        """Test EventType enum."""
        assert EventType.INSTRUCTION.value == "instruction"
        assert EventType.MEMORY_READ.value == "memory_read"
        assert EventType.MEMORY_WRITE.value == "memory_write"
        assert EventType.SYSCALL.value == "syscall"
        assert EventType.HOOK_TRIGGER.value == "hook_trigger"
        assert EventType.EXCEPTION.value == "exception"
        assert EventType.BREAKPOINT.value == "breakpoint"
        assert EventType.FUNCTION_ENTER.value == "function_enter"
        assert EventType.FUNCTION_EXIT.value == "function_exit"


# =============================================================================
# Integration Tests
# =============================================================================

class TestReportIntegration:
    """Integration tests for complete report workflows."""
    
    def test_full_workflow(self):
        """Test a complete report generation workflow."""
        # Create generator and record events
        gen = ReportGenerator()
        gen.start_recording()
        
        # Simulate some execution
        for addr in range(0x1000, 0x1010, 2):
            gen.record_instruction(addr, f"mov eax, {addr}")
        
        gen.record_function_call("init", 0x1000, [])
        gen.record_function_call("process", 0x1050, [0x100, 0x200], caller=0x1000)
        
        gen.record_hook_trigger("trace_hook", "code", 0x1000)
        gen.snapshot_registers(0x1000, {"rax": 0x100, "rbx": 0x200})
        
        gen.stop_recording()
        
        # Generate report
        report = gen.generate_report("Integration Test Report")
        
        # Verify all formats work
        json_out = report.to_json()
        assert json.loads(json_out)  # Valid JSON
        
        html_out = report.to_html()
        assert "<!DOCTYPE html>" in html_out
        
        md_out = report.to_markdown()
        assert "# Integration Test Report" in md_out
        
        text_out = report.to_text()
        assert "Integration Test Report" in text_out
    
    def test_save_all_formats(self):
        """Test saving in all formats."""
        report = (
            ReportBuilder("Test")
            .execution_section()
                .instruction(0x1000, "nop")
            .end()
            .build()
        )
        
        with tempfile.TemporaryDirectory() as tmpdir:
            for ext, fmt in [
                (".json", ReportFormat.JSON),
                (".html", ReportFormat.HTML),
                (".md", ReportFormat.MARKDOWN),
                (".txt", ReportFormat.TEXT),
            ]:
                path = Path(tmpdir) / f"report{ext}"
                saved = report.save(path)
                assert saved.exists()
                assert saved.stat().st_size > 0
    
    def test_complex_nested_custom_data(self):
        """Test complex nested data in custom sections."""
        report = (
            ReportBuilder("Complex Report")
            .custom_section("Analysis Results", data={
                "summary": {
                    "total_instructions": 1000,
                    "unique_addresses": 500,
                    "branches_taken": 100,
                },
                "hotspots": [
                    {"address": 0x1000, "count": 50},
                    {"address": 0x2000, "count": 30},
                ],
                "memory_accesses": {
                    "reads": 5000,
                    "writes": 2000,
                    "regions": ["stack", "heap", "code"],
                },
            })
            .build()
        )
        
        # All formats should handle nested data
        json.loads(report.to_json())  # Valid JSON
        assert "hotspots" in report.to_html()
        assert "hotspots" in report.to_markdown()
        assert "hotspots" in report.to_text()
