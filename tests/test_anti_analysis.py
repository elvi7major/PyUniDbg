"""
Tests for the anti-analysis detection module.
"""

import pytest
from pyunidbg.anti_analysis import (
    AntiAnalysisType,
    DetectionConfidence,
    TechniqueCategory,
    AntiAnalysisTechnique,
    DebuggerCheck,
    TimingMeasurement,
    VMIndicator,
    AntiDebugAPIs,
    VMDetectionPatterns,
    BreakpointPatterns,
    AntiDebugDetector,
    TimingDetector,
    VMDetector,
    ObfuscationDetector,
    AntiAnalysisDetector,
    create_anti_analysis_detector,
    quick_check,
)


# =============================================================================
# Enum Tests
# =============================================================================

class TestAntiAnalysisType:
    """Tests for AntiAnalysisType enum."""
    
    def test_anti_debug_types(self):
        """Test anti-debug type values."""
        assert AntiAnalysisType.DEBUGGER_DETECTION.name == "DEBUGGER_DETECTION"
        assert AntiAnalysisType.BREAKPOINT_DETECTION.name == "BREAKPOINT_DETECTION"
        assert AntiAnalysisType.ISDEBUGGERPRESENT.name == "ISDEBUGGERPRESENT"
    
    def test_timing_types(self):
        """Test timing type values."""
        assert AntiAnalysisType.TIMING_CHECK.name == "TIMING_CHECK"
        assert AntiAnalysisType.RDTSC_TIMING.name == "RDTSC_TIMING"
        assert AntiAnalysisType.PERFORMANCE_COUNTER.name == "PERFORMANCE_COUNTER"
    
    def test_vm_types(self):
        """Test VM detection type values."""
        assert AntiAnalysisType.VM_DETECTION.name == "VM_DETECTION"
        assert AntiAnalysisType.CPUID_CHECK.name == "CPUID_CHECK"
        assert AntiAnalysisType.HYPERVISOR_DETECTION.name == "HYPERVISOR_DETECTION"


class TestDetectionConfidence:
    """Tests for DetectionConfidence enum."""
    
    def test_confidence_ordering(self):
        """Test confidence levels are ordered."""
        assert DetectionConfidence.LOW < DetectionConfidence.MEDIUM
        assert DetectionConfidence.MEDIUM < DetectionConfidence.HIGH
        assert DetectionConfidence.HIGH < DetectionConfidence.CERTAIN


class TestTechniqueCategory:
    """Tests for TechniqueCategory enum."""
    
    def test_category_values(self):
        """Test category values."""
        assert TechniqueCategory.ANTI_DEBUG.name == "ANTI_DEBUG"
        assert TechniqueCategory.ANTI_VM.name == "ANTI_VM"
        assert TechniqueCategory.TIMING.name == "TIMING"
        assert TechniqueCategory.OBFUSCATION.name == "OBFUSCATION"


# =============================================================================
# Data Class Tests
# =============================================================================

class TestAntiAnalysisTechnique:
    """Tests for AntiAnalysisTechnique dataclass."""
    
    def test_create_technique(self):
        """Test creating a technique."""
        technique = AntiAnalysisTechnique(
            id="TEST-1",
            technique_type=AntiAnalysisType.DEBUGGER_DETECTION,
            category=TechniqueCategory.ANTI_DEBUG,
            confidence=DetectionConfidence.HIGH,
            address=0x1000,
            description="Test technique",
        )
        assert technique.id == "TEST-1"
        assert technique.technique_type == AntiAnalysisType.DEBUGGER_DETECTION
        assert technique.bypassed is False
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        technique = AntiAnalysisTechnique(
            id="TEST-1",
            technique_type=AntiAnalysisType.ISDEBUGGERPRESENT,
            category=TechniqueCategory.ANTI_DEBUG,
            confidence=DetectionConfidence.CERTAIN,
            address=0x1000,
            description="IsDebuggerPresent check",
        )
        d = technique.to_dict()
        assert d['id'] == "TEST-1"
        assert d['type'] == "ISDEBUGGERPRESENT"
        assert d['category'] == "ANTI_DEBUG"
        assert d['confidence'] == "CERTAIN"
    
    def test_str_representation(self):
        """Test string representation."""
        technique = AntiAnalysisTechnique(
            id="TEST-1",
            technique_type=AntiAnalysisType.DEBUGGER_DETECTION,
            category=TechniqueCategory.ANTI_DEBUG,
            confidence=DetectionConfidence.HIGH,
            address=0x1000,
            description="Debugger detected",
        )
        s = str(technique)
        assert "HIGH" in s
        assert "DEBUGGER_DETECTION" in s
        assert "0x1000" in s
    
    def test_bypassed_status(self):
        """Test bypassed status in string."""
        technique = AntiAnalysisTechnique(
            id="TEST-1",
            technique_type=AntiAnalysisType.DEBUGGER_DETECTION,
            category=TechniqueCategory.ANTI_DEBUG,
            confidence=DetectionConfidence.HIGH,
            address=0x1000,
            description="Test",
            bypassed=True,
            bypass_method="PEB patch",
        )
        s = str(technique)
        assert "BYPASSED" in s


class TestDebuggerCheck:
    """Tests for DebuggerCheck dataclass."""
    
    def test_create_check(self):
        """Test creating a debugger check."""
        check = DebuggerCheck(
            api_name="IsDebuggerPresent",
            address=0x1000,
            return_value=1,
        )
        assert check.api_name == "IsDebuggerPresent"
        assert check.return_value == 1


class TestTimingMeasurement:
    """Tests for TimingMeasurement dataclass."""
    
    def test_create_measurement(self):
        """Test creating a timing measurement."""
        measurement = TimingMeasurement(
            start_address=0x1000,
            end_address=0x2000,
            measured_cycles=50000,
            threshold_cycles=100000,
        )
        assert measurement.start_address == 0x1000
        assert measurement.is_suspicious is False
    
    def test_suspicious_measurement(self):
        """Test suspicious timing measurement."""
        measurement = TimingMeasurement(
            start_address=0x1000,
            end_address=0x2000,
            measured_cycles=200000,
            threshold_cycles=100000,
            is_suspicious=True,
        )
        assert measurement.is_suspicious is True


class TestVMIndicator:
    """Tests for VMIndicator dataclass."""
    
    def test_create_indicator(self):
        """Test creating a VM indicator."""
        indicator = VMIndicator(
            indicator_type='cpuid',
            value='VMwareVMware',
            vm_type='VMware',
            address=0x1000,
        )
        assert indicator.indicator_type == 'cpuid'
        assert indicator.vm_type == 'VMware'


# =============================================================================
# Pattern Database Tests
# =============================================================================

class TestAntiDebugAPIs:
    """Tests for AntiDebugAPIs class."""
    
    def test_windows_apis(self):
        """Test Windows API detection."""
        assert 'IsDebuggerPresent' in AntiDebugAPIs.WINDOWS
        assert 'NtQueryInformationProcess' in AntiDebugAPIs.WINDOWS
    
    def test_linux_apis(self):
        """Test Linux API detection."""
        assert 'ptrace' in AntiDebugAPIs.LINUX
    
    def test_get_api_info(self):
        """Test getting API info."""
        info = AntiDebugAPIs.get_api_info('IsDebuggerPresent')
        assert info is not None
        assert info['type'] == AntiAnalysisType.ISDEBUGGERPRESENT
    
    def test_is_anti_debug_api(self):
        """Test API detection."""
        assert AntiDebugAPIs.is_anti_debug_api('IsDebuggerPresent') is True
        assert AntiDebugAPIs.is_anti_debug_api('CreateFile') is False


class TestVMDetectionPatterns:
    """Tests for VMDetectionPatterns class."""
    
    def test_cpuid_vendors(self):
        """Test CPUID vendor detection."""
        assert VMDetectionPatterns.check_cpuid_vendor('VMwareVMware') == 'VMware'
        assert VMDetectionPatterns.check_cpuid_vendor('VBoxVBoxVBox') == 'VirtualBox'
        assert VMDetectionPatterns.check_cpuid_vendor('Unknown') is None
    
    def test_mac_prefix(self):
        """Test MAC prefix detection."""
        assert VMDetectionPatterns.check_mac_prefix('00:0C:29:AB:CD:EF') == 'VMware'
        assert VMDetectionPatterns.check_mac_prefix('08:00:27:AB:CD:EF') == 'VirtualBox'
        assert VMDetectionPatterns.check_mac_prefix('AA:BB:CC:DD:EE:FF') is None


class TestBreakpointPatterns:
    """Tests for BreakpointPatterns class."""
    
    def test_int3_opcode(self):
        """Test INT3 opcode value."""
        assert BreakpointPatterns.INT3_OPCODE == 0xCC
    
    def test_breakpoint_signatures(self):
        """Test breakpoint scan signatures exist."""
        assert len(BreakpointPatterns.BREAKPOINT_SCAN_SIGNATURES) > 0


# =============================================================================
# AntiDebugDetector Tests
# =============================================================================

class TestAntiDebugDetector:
    """Tests for AntiDebugDetector class."""
    
    def test_create_detector(self):
        """Test creating detector."""
        detector = AntiDebugDetector()
        assert detector is not None
        assert len(detector.get_techniques()) == 0
    
    def test_check_api_call(self):
        """Test API call detection."""
        detector = AntiDebugDetector()
        
        technique = detector.check_api_call('IsDebuggerPresent', 0x1000, return_value=1)
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.ISDEBUGGERPRESENT
    
    def test_check_non_antidebug_api(self):
        """Test non-antidebug API returns None."""
        detector = AntiDebugDetector()
        
        technique = detector.check_api_call('CreateFile', 0x1000)
        assert technique is None
    
    def test_check_peb_access(self):
        """Test PEB access detection."""
        detector = AntiDebugDetector()
        
        # BeingDebugged check
        technique = detector.check_peb_access(0x1000, 0x2)
        assert technique is not None
        assert technique.confidence == DetectionConfidence.CERTAIN
    
    def test_check_peb_ntglobalflag(self):
        """Test PEB NtGlobalFlag check."""
        detector = AntiDebugDetector()
        
        technique = detector.check_peb_access(0x1000, 0x68)
        assert technique is not None
        assert 'NtGlobalFlag' in technique.description
    
    def test_check_breakpoint_scan(self):
        """Test breakpoint scan detection."""
        detector = AntiDebugDetector()
        
        technique = detector.check_breakpoint_scan(
            0x1000, (0x2000, 0x3000), [0x2500]
        )
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.BREAKPOINT_DETECTION
    
    def test_check_debug_register_access(self):
        """Test debug register access detection."""
        detector = AntiDebugDetector()
        
        technique = detector.check_debug_register_access(0x1000, 'DR0')
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.DEBUG_REGISTER_CHECK
    
    def test_get_checks(self):
        """Test getting debugger checks."""
        detector = AntiDebugDetector()
        detector.check_api_call('IsDebuggerPresent', 0x1000)
        
        checks = detector.get_checks()
        assert len(checks) == 1
        assert checks[0].api_name == 'IsDebuggerPresent'


# =============================================================================
# TimingDetector Tests
# =============================================================================

class TestTimingDetector:
    """Tests for TimingDetector class."""
    
    def test_create_detector(self):
        """Test creating detector."""
        detector = TimingDetector()
        assert detector is not None
    
    def test_set_threshold(self):
        """Test setting threshold."""
        detector = TimingDetector(timing_threshold=50000)
        detector.set_threshold(100000)
        assert detector._threshold == 100000
    
    def test_check_rdtsc(self):
        """Test RDTSC detection."""
        detector = TimingDetector()
        
        technique = detector.check_rdtsc(0x1000)
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.RDTSC_TIMING
    
    def test_check_timing_delta_below_threshold(self):
        """Test timing delta below threshold."""
        detector = TimingDetector(timing_threshold=100000)
        
        technique = detector.check_timing_delta(0x1000, 0x2000, 50000)
        assert technique is None
    
    def test_check_timing_delta_above_threshold(self):
        """Test timing delta above threshold."""
        detector = TimingDetector(timing_threshold=100000)
        
        technique = detector.check_timing_delta(0x1000, 0x2000, 200000)
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.TIMING_CHECK
    
    def test_check_performance_counter(self):
        """Test performance counter API detection."""
        detector = TimingDetector()
        
        technique = detector.check_performance_counter(0x1000, 'QueryPerformanceCounter')
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.PERFORMANCE_COUNTER
    
    def test_check_non_timing_api(self):
        """Test non-timing API returns None."""
        detector = TimingDetector()
        
        technique = detector.check_performance_counter(0x1000, 'CreateFile')
        assert technique is None
    
    def test_get_measurements(self):
        """Test getting measurements."""
        detector = TimingDetector(timing_threshold=100000)
        detector.check_timing_delta(0x1000, 0x2000, 50000)
        
        measurements = detector.get_measurements()
        assert len(measurements) == 1


# =============================================================================
# VMDetector Tests
# =============================================================================

class TestVMDetector:
    """Tests for VMDetector class."""
    
    def test_create_detector(self):
        """Test creating detector."""
        detector = VMDetector()
        assert detector is not None
    
    def test_check_cpuid_hypervisor_bit(self):
        """Test CPUID hypervisor bit check."""
        detector = VMDetector()
        
        # Hypervisor bit set in ECX
        technique = detector.check_cpuid(0x1000, 0x1, {'ecx': 1 << 31})
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.CPUID_CHECK
    
    def test_check_cpuid_no_hypervisor(self):
        """Test CPUID without hypervisor bit."""
        detector = VMDetector()
        
        technique = detector.check_cpuid(0x1000, 0x1, {'ecx': 0})
        assert technique is None
    
    def test_check_registry_access(self):
        """Test registry access VM detection."""
        detector = VMDetector()
        
        technique = detector.check_registry_access(
            0x1000, r'HKLM\SOFTWARE\VMware, Inc.\VMware Tools'
        )
        assert technique is not None
        assert 'VMware' in technique.description
    
    def test_check_registry_non_vm(self):
        """Test registry access non-VM path."""
        detector = VMDetector()
        
        technique = detector.check_registry_access(
            0x1000, r'HKLM\SOFTWARE\Microsoft\Windows'
        )
        assert technique is None
    
    def test_check_file_access(self):
        """Test file access VM detection."""
        detector = VMDetector()
        
        technique = detector.check_file_access(
            0x1000, r'C:\Windows\System32\drivers\vmhgfs.sys'
        )
        assert technique is not None
        assert 'VMware' in technique.description
    
    def test_check_mac_address(self):
        """Test MAC address VM detection."""
        detector = VMDetector()
        
        technique = detector.check_mac_address(0x1000, '00:0C:29:AB:CD:EF')
        assert technique is not None
        assert 'VMware' in technique.description
    
    def test_check_mac_address_normal(self):
        """Test normal MAC address."""
        detector = VMDetector()
        
        technique = detector.check_mac_address(0x1000, 'AA:BB:CC:DD:EE:FF')
        assert technique is None
    
    def test_check_process_name(self):
        """Test process name VM detection."""
        detector = VMDetector()
        
        technique = detector.check_process_name(0x1000, 'vmtoolsd.exe')
        assert technique is not None
        assert 'VMware' in technique.description
    
    def test_get_indicators(self):
        """Test getting VM indicators."""
        detector = VMDetector()
        detector.check_registry_access(0x1000, r'HKLM\SOFTWARE\VMware, Inc.\VMware Tools')
        
        indicators = detector.get_indicators()
        assert len(indicators) == 1


# =============================================================================
# ObfuscationDetector Tests
# =============================================================================

class TestObfuscationDetector:
    """Tests for ObfuscationDetector class."""
    
    def test_create_detector(self):
        """Test creating detector."""
        detector = ObfuscationDetector()
        assert detector is not None
    
    def test_check_opaque_predicate(self):
        """Test opaque predicate detection."""
        detector = ObfuscationDetector()
        
        technique = detector.check_opaque_predicate(0x1000, always_true=True)
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.OPAQUE_PREDICATE
        assert 'true' in technique.description
    
    def test_check_anti_disassembly(self):
        """Test anti-disassembly detection."""
        detector = ObfuscationDetector()
        
        technique = detector.check_anti_disassembly(0x1000, 'junk_bytes')
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.ANTI_DISASSEMBLY
        assert 'Junk bytes' in technique.description
    
    def test_check_self_modifying_code(self):
        """Test self-modifying code detection."""
        detector = ObfuscationDetector()
        
        technique = detector.check_self_modifying_code(
            0x1000, (0x2000, 0x2100), is_code_section=True
        )
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.SELF_MODIFYING_CODE
    
    def test_check_self_modifying_data_section(self):
        """Test modifying data section (not flagged)."""
        detector = ObfuscationDetector()
        
        technique = detector.check_self_modifying_code(
            0x1000, (0x2000, 0x2100), is_code_section=False
        )
        assert technique is None
    
    def test_check_code_integrity(self):
        """Test code integrity check detection."""
        detector = ObfuscationDetector()
        
        technique = detector.check_code_integrity(0x1000, 'CRC32')
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.CODE_INTEGRITY_CHECK


# =============================================================================
# AntiAnalysisDetector Tests
# =============================================================================

class TestAntiAnalysisDetector:
    """Tests for AntiAnalysisDetector class."""
    
    def test_create_detector(self):
        """Test creating detector."""
        detector = AntiAnalysisDetector()
        assert detector is not None
        assert detector.technique_count == 0
    
    def test_check_api_call_antidebug(self):
        """Test API call detection for anti-debug."""
        detector = AntiAnalysisDetector()
        
        technique = detector.check_api_call('IsDebuggerPresent', 0x1000)
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.ISDEBUGGERPRESENT
    
    def test_check_api_call_timing(self):
        """Test API call detection for timing."""
        detector = AntiAnalysisDetector()
        
        technique = detector.check_api_call('QueryPerformanceCounter', 0x1000)
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.PERFORMANCE_COUNTER
    
    def test_check_instruction_rdtsc(self):
        """Test RDTSC instruction detection."""
        detector = AntiAnalysisDetector()
        
        technique = detector.check_instruction(0x1000, 'rdtsc')
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.RDTSC_TIMING
    
    def test_check_instruction_cpuid(self):
        """Test CPUID instruction detection."""
        detector = AntiAnalysisDetector()
        
        technique = detector.check_instruction(0x1000, 'cpuid')
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.CPUID_CHECK
    
    def test_check_instruction_debug_register(self):
        """Test debug register access detection."""
        detector = AntiAnalysisDetector()
        
        technique = detector.check_instruction(0x1000, 'mov', 'eax, dr0')
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.DEBUG_REGISTER_CHECK
    
    def test_check_instruction_int2d(self):
        """Test INT 2D detection."""
        detector = AntiAnalysisDetector()
        
        technique = detector.check_instruction(0x1000, 'int', '2d')
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.DEBUGGER_DETECTION
    
    def test_check_memory_access_breakpoint_scan(self):
        """Test memory access for breakpoint scanning."""
        detector = AntiAnalysisDetector()
        
        # Data containing int3 byte
        technique = detector.check_memory_access(0x1000, 0x2000, False, b'\x90\xCC\x90')
        assert technique is not None
        assert technique.technique_type == AntiAnalysisType.BREAKPOINT_DETECTION
    
    def test_add_callback(self):
        """Test adding callback."""
        detector = AntiAnalysisDetector()
        
        captured = []
        detector.add_callback(lambda t: captured.append(t))
        
        detector.check_api_call('IsDebuggerPresent', 0x1000)
        assert len(captured) == 1
    
    def test_get_all_techniques(self):
        """Test getting all techniques."""
        detector = AntiAnalysisDetector()
        
        detector.check_api_call('IsDebuggerPresent', 0x1000)
        detector.check_instruction(0x2000, 'rdtsc')
        detector.vm.check_mac_address(0x3000, '00:0C:29:AB:CD:EF')
        detector.obfuscation.check_opaque_predicate(0x4000, True)
        
        techniques = detector.get_all_techniques()
        assert len(techniques) == 4
    
    def test_get_techniques_by_category(self):
        """Test getting techniques by category."""
        detector = AntiAnalysisDetector()
        
        detector.check_api_call('IsDebuggerPresent', 0x1000)
        detector.check_instruction(0x2000, 'rdtsc')
        
        anti_debug = detector.get_techniques_by_category(TechniqueCategory.ANTI_DEBUG)
        assert len(anti_debug) == 1
        
        timing = detector.get_techniques_by_category(TechniqueCategory.TIMING)
        assert len(timing) == 1
    
    def test_get_summary(self):
        """Test getting summary."""
        detector = AntiAnalysisDetector()
        
        detector.check_api_call('IsDebuggerPresent', 0x1000)
        detector.check_instruction(0x2000, 'rdtsc')
        
        summary = detector.get_summary()
        assert summary['total'] == 2
        assert 'by_category' in summary
        assert 'by_type' in summary
    
    def test_generate_report(self):
        """Test report generation."""
        detector = AntiAnalysisDetector()
        
        detector.check_api_call('IsDebuggerPresent', 0x1000)
        detector.check_instruction(0x2000, 'rdtsc')
        
        report = detector.generate_report()
        assert 'ANTI-ANALYSIS DETECTION REPORT' in report
        assert 'Total Techniques Detected: 2' in report


# =============================================================================
# Helper Function Tests
# =============================================================================

class TestHelperFunctions:
    """Tests for helper functions."""
    
    def test_create_anti_analysis_detector(self):
        """Test create_anti_analysis_detector helper."""
        detector = create_anti_analysis_detector()
        assert isinstance(detector, AntiAnalysisDetector)
    
    def test_quick_check(self):
        """Test quick_check helper."""
        detector = create_anti_analysis_detector()
        detector.check_api_call('IsDebuggerPresent', 0x1000)
        
        result = quick_check(detector)
        assert result['total'] == 1


# =============================================================================
# Integration Tests
# =============================================================================

class TestAntiAnalysisIntegration:
    """Integration tests for anti-analysis detection."""
    
    def test_full_analysis_session(self):
        """Test a full analysis session."""
        detector = create_anti_analysis_detector()
        
        # Simulate various anti-analysis detections
        detector.check_api_call('IsDebuggerPresent', 0x1000)
        detector.check_api_call('NtQueryInformationProcess', 0x1100)
        detector.check_instruction(0x2000, 'rdtsc')
        detector.check_instruction(0x2100, 'cpuid')
        detector.vm.check_registry_access(0x3000, r'HKLM\SOFTWARE\VMware, Inc.\VMware Tools')
        detector.obfuscation.check_opaque_predicate(0x4000, True)
        
        summary = detector.get_summary()
        assert summary['total'] == 6
        assert 'ANTI_DEBUG' in summary['by_category']
        assert 'TIMING' in summary['by_category']
        assert 'ANTI_VM' in summary['by_category']
        assert 'OBFUSCATION' in summary['by_category']
    
    def test_category_filtering(self):
        """Test filtering by category."""
        detector = create_anti_analysis_detector()
        
        detector.check_api_call('IsDebuggerPresent', 0x1000)
        detector.check_api_call('QueryPerformanceCounter', 0x2000)
        detector.vm.check_mac_address(0x3000, '00:0C:29:AB:CD:EF')
        
        anti_debug = detector.get_techniques_by_category(TechniqueCategory.ANTI_DEBUG)
        timing = detector.get_techniques_by_category(TechniqueCategory.TIMING)
        anti_vm = detector.get_techniques_by_category(TechniqueCategory.ANTI_VM)
        
        assert len(anti_debug) == 1
        assert len(timing) == 1
        assert len(anti_vm) == 1
    
    def test_vm_indicator_collection(self):
        """Test VM indicator collection."""
        detector = create_anti_analysis_detector()
        
        detector.vm.check_registry_access(0x1000, r'HKLM\SOFTWARE\VMware, Inc.\VMware Tools')
        detector.vm.check_file_access(0x2000, r'C:\Windows\System32\drivers\VBoxMouse.sys')
        
        indicators = detector.vm.get_indicators()
        assert len(indicators) >= 1
    
    def test_report_generation(self):
        """Test comprehensive report generation."""
        detector = create_anti_analysis_detector()
        
        detector.check_api_call('IsDebuggerPresent', 0x1000)
        detector.check_instruction(0x2000, 'rdtsc')
        detector.vm.check_mac_address(0x3000, '00:0C:29:AB:CD:EF')
        
        report = detector.generate_report()
        
        # Verify report sections
        assert 'ANTI_DEBUG' in report
        assert 'TIMING' in report
        assert 'ANTI_VM' in report
        assert 'IsDebuggerPresent' in report or 'ISDEBUGGERPRESENT' in report


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
