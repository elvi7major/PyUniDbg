"""
Tests for Dynamic Instrumentation module.
"""

import pytest
import time

from pyunidbg.instrumentation import (
    HookType, PatchType, TraceLevel,
    Hook, Patch, TraceEntry, FunctionInfo, MemoryWatchpoint, ProfileSample,
    InstrumentationEngine, ScriptEngine,
    create_instrumentation_engine, create_script_engine
)


class TestHookType:
    """Tests for HookType enum."""
    
    def test_function_entry(self):
        """Test FUNCTION_ENTRY type."""
        assert HookType.FUNCTION_ENTRY is not None
    
    def test_function_exit(self):
        """Test FUNCTION_EXIT type."""
        assert HookType.FUNCTION_EXIT is not None
    
    def test_instruction(self):
        """Test INSTRUCTION type."""
        assert HookType.INSTRUCTION is not None
    
    def test_memory_read(self):
        """Test MEMORY_READ type."""
        assert HookType.MEMORY_READ is not None
    
    def test_memory_write(self):
        """Test MEMORY_WRITE type."""
        assert HookType.MEMORY_WRITE is not None
    
    def test_syscall_entry(self):
        """Test SYSCALL_ENTRY type."""
        assert HookType.SYSCALL_ENTRY is not None


class TestPatchType:
    """Tests for PatchType enum."""
    
    def test_nop(self):
        """Test NOP type."""
        assert PatchType.NOP is not None
    
    def test_jump(self):
        """Test JUMP type."""
        assert PatchType.JUMP is not None
    
    def test_call(self):
        """Test CALL type."""
        assert PatchType.CALL is not None
    
    def test_data(self):
        """Test DATA type."""
        assert PatchType.DATA is not None
    
    def test_trampoline(self):
        """Test TRAMPOLINE type."""
        assert PatchType.TRAMPOLINE is not None


class TestTraceLevel:
    """Tests for TraceLevel enum."""
    
    def test_none(self):
        """Test NONE level."""
        assert TraceLevel.NONE.value == 0
    
    def test_calls(self):
        """Test CALLS level."""
        assert TraceLevel.CALLS.value == 1
    
    def test_basic_blocks(self):
        """Test BASIC_BLOCKS level."""
        assert TraceLevel.BASIC_BLOCKS.value == 2
    
    def test_instructions(self):
        """Test INSTRUCTIONS level."""
        assert TraceLevel.INSTRUCTIONS.value == 3
    
    def test_detailed(self):
        """Test DETAILED level."""
        assert TraceLevel.DETAILED.value == 4


class TestHook:
    """Tests for Hook dataclass."""
    
    def test_create_hook(self):
        """Test creating hook."""
        hook = Hook(
            id=1,
            hook_type=HookType.INSTRUCTION,
            address=0x1000,
            callback=lambda a, c, d: None
        )
        
        assert hook.id == 1
        assert hook.hook_type == HookType.INSTRUCTION
        assert hook.address == 0x1000
        assert hook.enabled
    
    def test_hook_defaults(self):
        """Test hook default values."""
        hook = Hook(
            id=1,
            hook_type=HookType.INSTRUCTION,
            address=0x1000,
            callback=lambda a, c, d: None
        )
        
        assert hook.hit_count == 0
        assert hook.condition is None
        assert hook.user_data is None
        assert hook.end_address is None


class TestPatch:
    """Tests for Patch dataclass."""
    
    def test_create_patch(self):
        """Test creating patch."""
        patch = Patch(
            id=1,
            address=0x1000,
            patch_type=PatchType.NOP,
            original_bytes=b'\x00\x00\x00\x00',
            patch_bytes=b'\x1F\x20\x03\xD5'
        )
        
        assert patch.id == 1
        assert patch.address == 0x1000
        assert patch.enabled


class TestTraceEntry:
    """Tests for TraceEntry dataclass."""
    
    def test_create_entry(self):
        """Test creating trace entry."""
        entry = TraceEntry(
            timestamp=time.time(),
            address=0x1000,
            instruction="mov x0, x1"
        )
        
        assert entry.address == 0x1000
        assert entry.instruction == "mov x0, x1"
    
    def test_entry_with_registers(self):
        """Test entry with registers."""
        entry = TraceEntry(
            timestamp=time.time(),
            address=0x1000,
            registers={'x0': 42, 'x1': 100}
        )
        
        assert entry.registers['x0'] == 42


class TestFunctionInfo:
    """Tests for FunctionInfo dataclass."""
    
    def test_create_function_info(self):
        """Test creating function info."""
        info = FunctionInfo(address=0x1000, name="test_func")
        
        assert info.address == 0x1000
        assert info.name == "test_func"
        assert info.call_count == 0


class TestMemoryWatchpoint:
    """Tests for MemoryWatchpoint dataclass."""
    
    def test_create_watchpoint(self):
        """Test creating watchpoint."""
        wp = MemoryWatchpoint(
            id=1,
            address=0x1000,
            size=4
        )
        
        assert wp.id == 1
        assert wp.address == 0x1000
        assert wp.size == 4
        assert wp.watch_read
        assert wp.watch_write


class TestProfileSample:
    """Tests for ProfileSample dataclass."""
    
    def test_create_sample(self):
        """Test creating profile sample."""
        sample = ProfileSample(address=0x1000)
        
        assert sample.address == 0x1000
        assert sample.count == 0
        assert sample.total_time == 0.0


class TestInstrumentationEngine:
    """Tests for InstrumentationEngine class."""
    
    def test_create_engine(self):
        """Test creating engine."""
        engine = InstrumentationEngine()
        assert engine is not None
    
    # ==================== Hook Tests ====================
    
    def test_add_hook(self):
        """Test adding a hook."""
        engine = InstrumentationEngine()
        
        hook_id = engine.add_hook(
            HookType.INSTRUCTION,
            0x1000,
            lambda a, c, d: None
        )
        
        assert hook_id == 1
        assert hook_id in engine._hooks
    
    def test_add_multiple_hooks(self):
        """Test adding multiple hooks."""
        engine = InstrumentationEngine()
        
        id1 = engine.add_hook(HookType.INSTRUCTION, 0x1000, lambda a, c, d: None)
        id2 = engine.add_hook(HookType.INSTRUCTION, 0x1004, lambda a, c, d: None)
        id3 = engine.add_hook(HookType.CALL, 0x1000, lambda a, c, d: None)
        
        assert id1 != id2 != id3
        assert len(engine._hooks) == 3
    
    def test_remove_hook(self):
        """Test removing a hook."""
        engine = InstrumentationEngine()
        
        hook_id = engine.add_hook(HookType.INSTRUCTION, 0x1000, lambda a, c, d: None)
        
        assert engine.remove_hook(hook_id)
        assert hook_id not in engine._hooks
    
    def test_remove_nonexistent_hook(self):
        """Test removing nonexistent hook."""
        engine = InstrumentationEngine()
        
        assert not engine.remove_hook(999)
    
    def test_enable_disable_hook(self):
        """Test enabling/disabling hooks."""
        engine = InstrumentationEngine()
        
        hook_id = engine.add_hook(HookType.INSTRUCTION, 0x1000, lambda a, c, d: None)
        
        assert engine._hooks[hook_id].enabled
        
        engine.disable_hook(hook_id)
        assert not engine._hooks[hook_id].enabled
        
        engine.enable_hook(hook_id)
        assert engine._hooks[hook_id].enabled
    
    def test_get_hook(self):
        """Test getting hook by ID."""
        engine = InstrumentationEngine()
        
        hook_id = engine.add_hook(HookType.INSTRUCTION, 0x1000, lambda a, c, d: None)
        hook = engine.get_hook(hook_id)
        
        assert hook is not None
        assert hook.address == 0x1000
    
    def test_get_hooks_at_address(self):
        """Test getting hooks at address."""
        engine = InstrumentationEngine()
        
        engine.add_hook(HookType.INSTRUCTION, 0x1000, lambda a, c, d: None)
        engine.add_hook(HookType.CALL, 0x1000, lambda a, c, d: None)
        engine.add_hook(HookType.INSTRUCTION, 0x2000, lambda a, c, d: None)
        
        hooks = engine.get_hooks_at_address(0x1000)
        
        assert len(hooks) == 2
    
    def test_get_hooks_by_type(self):
        """Test getting hooks by type."""
        engine = InstrumentationEngine()
        
        engine.add_hook(HookType.INSTRUCTION, 0x1000, lambda a, c, d: None)
        engine.add_hook(HookType.INSTRUCTION, 0x2000, lambda a, c, d: None)
        engine.add_hook(HookType.CALL, 0x3000, lambda a, c, d: None)
        
        hooks = engine.get_hooks_by_type(HookType.INSTRUCTION)
        
        assert len(hooks) == 2
    
    def test_trigger_hook(self):
        """Test triggering hook."""
        engine = InstrumentationEngine()
        
        triggered = []
        def callback(addr, ctx, data):
            triggered.append(addr)
            return "result"
        
        engine.add_hook(HookType.INSTRUCTION, 0x1000, callback)
        
        results = engine.trigger_hook(0x1000, HookType.INSTRUCTION, {})
        
        assert len(triggered) == 1
        assert triggered[0] == 0x1000
        assert results == ["result"]
    
    def test_trigger_disabled_hook(self):
        """Test that disabled hooks don't trigger."""
        engine = InstrumentationEngine()
        
        triggered = []
        hook_id = engine.add_hook(
            HookType.INSTRUCTION,
            0x1000,
            lambda a, c, d: triggered.append(a)
        )
        
        engine.disable_hook(hook_id)
        engine.trigger_hook(0x1000, HookType.INSTRUCTION, {})
        
        assert len(triggered) == 0
    
    def test_hook_with_condition(self):
        """Test hook with condition."""
        engine = InstrumentationEngine()
        
        triggered = []
        
        engine.add_hook(
            HookType.INSTRUCTION,
            0x1000,
            lambda a, c, d: triggered.append(a),
            condition=lambda ctx: ctx.get('flag', False)
        )
        
        # Should not trigger
        engine.trigger_hook(0x1000, HookType.INSTRUCTION, {'flag': False})
        assert len(triggered) == 0
        
        # Should trigger
        engine.trigger_hook(0x1000, HookType.INSTRUCTION, {'flag': True})
        assert len(triggered) == 1
    
    def test_hook_statistics(self):
        """Test hook statistics."""
        engine = InstrumentationEngine()
        
        hook_id = engine.add_hook(
            HookType.INSTRUCTION,
            0x1000,
            lambda a, c, d: None
        )
        
        engine.trigger_hook(0x1000, HookType.INSTRUCTION, {})
        engine.trigger_hook(0x1000, HookType.INSTRUCTION, {})
        engine.trigger_hook(0x1000, HookType.INSTRUCTION, {})
        
        hook = engine.get_hook(hook_id)
        assert hook.hit_count == 3
    
    # ==================== Function Hooking Tests ====================
    
    def test_hook_function(self):
        """Test hooking a function."""
        engine = InstrumentationEngine()
        
        entries = []
        exits = []
        
        engine.hook_function(
            0x1000,
            "test_func",
            on_entry=lambda a, c: entries.append(a),
            on_exit=lambda a, c: exits.append(a)
        )
        
        assert "test_func" in engine._function_by_name
        assert 0x1000 in engine._functions
    
    def test_get_function_info(self):
        """Test getting function info."""
        engine = InstrumentationEngine()
        
        engine.hook_function(0x1000, "my_func")
        
        info = engine.get_function_info(0x1000)
        
        assert info is not None
        assert info.name == "my_func"
    
    def test_get_function_by_name(self):
        """Test getting function by name."""
        engine = InstrumentationEngine()
        
        engine.hook_function(0x1000, "my_func")
        
        info = engine.get_function_by_name("my_func")
        
        assert info is not None
        assert info.address == 0x1000
    
    # ==================== Patch Tests ====================
    
    def test_add_patch(self):
        """Test adding a patch."""
        engine = InstrumentationEngine()
        
        patch_id = engine.add_patch(
            0x1000,
            b'\x00\x00\x00\x00',
            b'\x01\x02\x03\x04'
        )
        
        assert patch_id == 1
        assert patch_id in engine._patches
    
    def test_nop_patch_arm64(self):
        """Test creating ARM64 NOP patch."""
        engine = InstrumentationEngine()
        
        patch_id = engine.nop_patch(0x1000, 8, b'\x01\x02\x03\x04\x05\x06\x07\x08', arm64=True)
        
        patch = engine.get_patch(patch_id)
        assert patch is not None
        assert patch.patch_type == PatchType.NOP
        assert len(patch.patch_bytes) == 8
    
    def test_nop_patch_arm32(self):
        """Test creating ARM32 NOP patch."""
        engine = InstrumentationEngine()
        
        patch_id = engine.nop_patch(0x1000, 4, b'\x01\x02\x03\x04', arm64=False)
        
        patch = engine.get_patch(patch_id)
        assert patch is not None
        assert len(patch.patch_bytes) == 4
    
    def test_jump_patch_arm64(self):
        """Test creating ARM64 jump patch."""
        engine = InstrumentationEngine()
        
        patch_id = engine.jump_patch(0x1000, 0x2000, b'\x01\x02\x03\x04', arm64=True)
        
        patch = engine.get_patch(patch_id)
        assert patch is not None
        assert patch.patch_type == PatchType.JUMP
    
    def test_jump_patch_far(self):
        """Test creating far jump patch."""
        engine = InstrumentationEngine()
        
        # Far jump (needs trampoline)
        patch_id = engine.jump_patch(0x1000, 0x100000000, b'\x01\x02\x03\x04', arm64=True)
        
        patch = engine.get_patch(patch_id)
        assert patch is not None
        # Far jump uses trampoline (16 bytes)
        assert len(patch.patch_bytes) == 16
    
    def test_remove_patch(self):
        """Test removing a patch."""
        engine = InstrumentationEngine()
        
        patch_id = engine.add_patch(0x1000, b'\x00', b'\x01')
        
        assert engine.remove_patch(patch_id)
        assert patch_id not in engine._patches
    
    def test_enable_disable_patch(self):
        """Test enabling/disabling patches."""
        engine = InstrumentationEngine()
        
        patch_id = engine.add_patch(0x1000, b'\x00', b'\x01')
        
        engine.disable_patch(patch_id)
        assert not engine._patches[patch_id].enabled
        
        engine.enable_patch(patch_id)
        assert engine._patches[patch_id].enabled
    
    def test_get_patch_at_address(self):
        """Test getting patch at address."""
        engine = InstrumentationEngine()
        
        engine.add_patch(0x1000, b'\x00', b'\x01')
        
        patch = engine.get_patch_at_address(0x1000)
        assert patch is not None
        assert patch.address == 0x1000
    
    # ==================== Watchpoint Tests ====================
    
    def test_add_watchpoint(self):
        """Test adding a watchpoint."""
        engine = InstrumentationEngine()
        
        wp_id = engine.add_watchpoint(0x1000, 4)
        
        assert wp_id == 1
        assert wp_id in engine._watchpoints
    
    def test_add_watchpoint_with_callback(self):
        """Test adding watchpoint with callback."""
        engine = InstrumentationEngine()
        
        accesses = []
        
        wp_id = engine.add_watchpoint(
            0x1000, 4,
            callback=lambda a, s, w, c: accesses.append((a, s, w))
        )
        
        engine.check_watchpoint(0x1002, 2, False, {})
        
        assert len(accesses) == 1
        assert accesses[0] == (0x1002, 2, False)
    
    def test_remove_watchpoint(self):
        """Test removing a watchpoint."""
        engine = InstrumentationEngine()
        
        wp_id = engine.add_watchpoint(0x1000, 4)
        
        assert engine.remove_watchpoint(wp_id)
        assert wp_id not in engine._watchpoints
    
    def test_check_watchpoint_read(self):
        """Test checking read access."""
        engine = InstrumentationEngine()
        
        accesses = []
        engine.add_watchpoint(
            0x1000, 8,
            callback=lambda a, s, w, c: accesses.append(w),
            watch_read=True,
            watch_write=False
        )
        
        engine.check_watchpoint(0x1000, 4, False, {})  # Read
        engine.check_watchpoint(0x1000, 4, True, {})   # Write - should not trigger
        
        assert len(accesses) == 1
        assert accesses[0] == False  # Read
    
    def test_check_watchpoint_write(self):
        """Test checking write access."""
        engine = InstrumentationEngine()
        
        accesses = []
        engine.add_watchpoint(
            0x1000, 8,
            callback=lambda a, s, w, c: accesses.append(w),
            watch_read=False,
            watch_write=True
        )
        
        engine.check_watchpoint(0x1000, 4, False, {})  # Read - should not trigger
        engine.check_watchpoint(0x1000, 4, True, {})   # Write
        
        assert len(accesses) == 1
        assert accesses[0] == True  # Write
    
    def test_watchpoint_hit_count(self):
        """Test watchpoint hit count."""
        engine = InstrumentationEngine()
        
        wp_id = engine.add_watchpoint(0x1000, 4)
        
        engine.check_watchpoint(0x1000, 2, False, {})
        engine.check_watchpoint(0x1002, 2, True, {})
        
        wp = engine.get_watchpoint(wp_id)
        assert wp.hit_count == 2
    
    def test_watchpoint_condition(self):
        """Test watchpoint with condition."""
        engine = InstrumentationEngine()
        
        accesses = []
        engine.add_watchpoint(
            0x1000, 4,
            callback=lambda a, s, w, c: accesses.append(a),
            condition=lambda ctx: ctx.get('allow', False)
        )
        
        engine.check_watchpoint(0x1000, 4, False, {'allow': False})
        assert len(accesses) == 0
        
        engine.check_watchpoint(0x1000, 4, False, {'allow': True})
        assert len(accesses) == 1
    
    # ==================== Tracing Tests ====================
    
    def test_enable_disable_tracing(self):
        """Test enabling/disabling tracing."""
        engine = InstrumentationEngine()
        
        assert not engine._trace_enabled
        
        engine.enable_tracing()
        assert engine._trace_enabled
        
        engine.disable_tracing()
        assert not engine._trace_enabled
    
    def test_add_trace_entry(self):
        """Test adding trace entry."""
        engine = InstrumentationEngine()
        engine.enable_tracing()
        
        engine.add_trace_entry(0x1000, "mov x0, x1")
        engine.add_trace_entry(0x1004, "add x0, x0, #1")
        
        trace = engine.get_trace()
        
        assert len(trace) == 2
        assert trace[0].address == 0x1000
        assert trace[1].address == 0x1004
    
    def test_trace_disabled_no_entries(self):
        """Test that trace entries aren't added when disabled."""
        engine = InstrumentationEngine()
        
        engine.add_trace_entry(0x1000, "mov x0, x1")
        
        trace = engine.get_trace()
        assert len(trace) == 0
    
    def test_clear_trace(self):
        """Test clearing trace."""
        engine = InstrumentationEngine()
        engine.enable_tracing()
        
        engine.add_trace_entry(0x1000, "mov x0, x1")
        engine.clear_trace()
        
        assert len(engine.get_trace()) == 0
    
    def test_max_trace_entries(self):
        """Test max trace entries limit."""
        engine = InstrumentationEngine()
        engine.enable_tracing()
        engine.set_max_trace_entries(5)
        
        for i in range(10):
            engine.add_trace_entry(0x1000 + i)
        
        trace = engine.get_trace()
        assert len(trace) == 5
        # Should have the last 5 entries
        assert trace[0].address == 0x1005
    
    def test_trace_level(self):
        """Test trace level setting."""
        engine = InstrumentationEngine()
        
        engine.enable_tracing(TraceLevel.CALLS)
        assert engine._trace_level == TraceLevel.CALLS
    
    # ==================== Profiling Tests ====================
    
    def test_enable_disable_profiling(self):
        """Test enabling/disabling profiling."""
        engine = InstrumentationEngine()
        
        assert not engine._profiling_enabled
        
        engine.enable_profiling()
        assert engine._profiling_enabled
        
        engine.disable_profiling()
        assert not engine._profiling_enabled
    
    def test_record_sample(self):
        """Test recording profile sample."""
        engine = InstrumentationEngine()
        engine.enable_profiling()
        
        engine.record_sample(0x1000, 0.001)
        engine.record_sample(0x1000, 0.002)
        engine.record_sample(0x2000, 0.003)
        
        data = engine.get_profile_data()
        
        assert 0x1000 in data
        assert 0x2000 in data
        assert data[0x1000].count == 2
    
    def test_profile_min_max(self):
        """Test profile min/max tracking."""
        engine = InstrumentationEngine()
        engine.enable_profiling()
        
        engine.record_sample(0x1000, 0.001)
        engine.record_sample(0x1000, 0.003)
        engine.record_sample(0x1000, 0.002)
        
        data = engine.get_profile_data()
        
        assert data[0x1000].min_time == 0.001
        assert data[0x1000].max_time == 0.003
        assert data[0x1000].total_time == 0.006
    
    def test_get_hotspots(self):
        """Test getting hotspots."""
        engine = InstrumentationEngine()
        engine.enable_profiling()
        
        engine.record_sample(0x1000, 0.001)
        engine.record_sample(0x2000, 0.010)
        engine.record_sample(0x3000, 0.005)
        
        hotspots = engine.get_hotspots(2)
        
        assert len(hotspots) == 2
        assert hotspots[0].address == 0x2000  # Highest time
        assert hotspots[1].address == 0x3000
    
    def test_get_most_called(self):
        """Test getting most called addresses."""
        engine = InstrumentationEngine()
        engine.enable_profiling()
        
        for _ in range(5):
            engine.record_sample(0x1000, 0.001)
        for _ in range(10):
            engine.record_sample(0x2000, 0.001)
        for _ in range(3):
            engine.record_sample(0x3000, 0.001)
        
        most_called = engine.get_most_called(2)
        
        assert len(most_called) == 2
        assert most_called[0].address == 0x2000  # 10 calls
        assert most_called[0].count == 10
    
    def test_reset_profile(self):
        """Test resetting profile."""
        engine = InstrumentationEngine()
        engine.enable_profiling()
        
        engine.record_sample(0x1000, 0.001)
        engine.reset_profile()
        
        assert len(engine.get_profile_data()) == 0
    
    # ==================== Convenience Methods ====================
    
    def test_intercept(self):
        """Test function interception."""
        engine = InstrumentationEngine()
        
        def replacement(ctx):
            return 42
        
        hook_id = engine.intercept(0x1000, replacement)
        
        results = engine.trigger_hook(0x1000, HookType.FUNCTION_ENTRY, {})
        
        assert len(results) == 1
    
    def test_trace_calls(self):
        """Test tracing multiple calls."""
        engine = InstrumentationEngine()
        
        calls = []
        hook_ids = engine.trace_calls(
            [0x1000, 0x2000, 0x3000],
            callback=lambda a, c: calls.append(a)
        )
        
        assert len(hook_ids) == 3
    
    def test_log_memory_access(self):
        """Test memory access logging."""
        engine = InstrumentationEngine()
        
        logs = []
        wp_id = engine.log_memory_access(0x1000, 0x2000, logs.append)
        
        engine.check_watchpoint(0x1500, 4, False, {})
        engine.check_watchpoint(0x1800, 4, True, {})
        
        assert len(logs) == 2
        assert "[READ]" in logs[0]
        assert "[WRITE]" in logs[1]
    
    # ==================== Statistics & Reset ====================
    
    def test_get_statistics(self):
        """Test getting statistics."""
        engine = InstrumentationEngine()
        
        engine.add_hook(HookType.INSTRUCTION, 0x1000, lambda a, c, d: None)
        engine.add_patch(0x1000, b'\x00', b'\x01')
        engine.add_watchpoint(0x1000, 4)
        
        stats = engine.get_statistics()
        
        assert stats['total_hooks'] == 1
        assert stats['total_patches'] == 1
        assert stats['total_watchpoints'] == 1
    
    def test_reset(self):
        """Test reset."""
        engine = InstrumentationEngine()
        
        engine.add_hook(HookType.INSTRUCTION, 0x1000, lambda a, c, d: None)
        engine.add_patch(0x1000, b'\x00', b'\x01')
        engine.add_watchpoint(0x1000, 4)
        engine.enable_tracing()
        engine.add_trace_entry(0x1000, "test")
        
        engine.reset()
        
        assert len(engine._hooks) == 0
        assert len(engine._patches) == 0
        assert len(engine._watchpoints) == 0
        assert len(engine._trace) == 0


class TestScriptEngine:
    """Tests for ScriptEngine class."""
    
    def test_create_script_engine(self):
        """Test creating script engine."""
        instr = InstrumentationEngine()
        script = ScriptEngine(instr)
        
        assert script is not None
    
    def test_register_global(self):
        """Test registering global variable."""
        instr = InstrumentationEngine()
        script = ScriptEngine(instr)
        
        script.register_global('my_var', 42)
        
        assert script._script_globals['my_var'] == 42
    
    def test_load_script(self):
        """Test loading a script."""
        instr = InstrumentationEngine()
        script = ScriptEngine(instr)
        
        script.load_script('test', 'result = 1 + 1')
        
        assert 'test' in script._scripts
    
    def test_run_script(self):
        """Test running a script."""
        instr = InstrumentationEngine()
        script = ScriptEngine(instr)
        
        script.load_script('test', 'result = 1 + 1')
        result = script.run_script('test')
        
        assert result == 2
    
    def test_run_nonexistent_script(self):
        """Test running nonexistent script."""
        instr = InstrumentationEngine()
        script = ScriptEngine(instr)
        
        with pytest.raises(ValueError):
            script.run_script('nonexistent')
    
    def test_execute_direct(self):
        """Test executing script directly."""
        instr = InstrumentationEngine()
        script = ScriptEngine(instr)
        
        result = script.execute('result = 10 * 5')
        
        assert result == 50
    
    def test_script_access_engine(self):
        """Test script accessing engine."""
        instr = InstrumentationEngine()
        script = ScriptEngine(instr)
        
        script.execute('''
engine.add_hook(HookType.INSTRUCTION, 0x1000, lambda a, c, d: None)
result = len(engine._hooks)
        ''')
        
        assert len(instr._hooks) == 1
    
    def test_script_with_globals(self):
        """Test script with registered globals."""
        instr = InstrumentationEngine()
        script = ScriptEngine(instr)
        
        script.register_global('base_addr', 0x1000)
        result = script.execute('result = base_addr + 0x100')
        
        assert result == 0x1100


class TestConvenienceFunctions:
    """Tests for convenience functions."""
    
    def test_create_instrumentation_engine(self):
        """Test create_instrumentation_engine function."""
        engine = create_instrumentation_engine()
        assert isinstance(engine, InstrumentationEngine)
    
    def test_create_script_engine(self):
        """Test create_script_engine function."""
        instr = create_instrumentation_engine()
        script = create_script_engine(instr)
        
        assert isinstance(script, ScriptEngine)


class TestIntegration:
    """Integration tests."""
    
    def test_full_hook_workflow(self):
        """Test complete hook workflow."""
        engine = create_instrumentation_engine()
        
        calls = []
        
        # Add instruction hook
        hook_id = engine.add_hook(
            HookType.INSTRUCTION,
            0x1000,
            lambda a, c, d: calls.append(a)
        )
        
        # Trigger multiple times
        for _ in range(5):
            engine.trigger_hook(0x1000, HookType.INSTRUCTION, {})
        
        # Check statistics
        hook = engine.get_hook(hook_id)
        
        assert len(calls) == 5
        assert hook.hit_count == 5
    
    def test_full_profiling_workflow(self):
        """Test complete profiling workflow."""
        engine = create_instrumentation_engine()
        engine.enable_profiling()
        
        # Simulate execution with timing
        import random
        for _ in range(100):
            addr = random.choice([0x1000, 0x2000, 0x3000])
            elapsed = random.uniform(0.001, 0.010)
            engine.record_sample(addr, elapsed)
        
        # Get results
        hotspots = engine.get_hotspots(3)
        most_called = engine.get_most_called(3)
        
        assert len(hotspots) == 3
        assert len(most_called) == 3
    
    def test_combined_instrumentation(self):
        """Test combined hooks, patches, watchpoints."""
        engine = create_instrumentation_engine()
        
        events = []
        
        # Add hook
        engine.add_hook(
            HookType.INSTRUCTION,
            0x1000,
            lambda a, c, d: events.append(('hook', a))
        )
        
        # Add patch
        engine.add_patch(0x1000, b'\x00\x00', b'\xFF\xFF')
        
        # Add watchpoint
        engine.add_watchpoint(
            0x2000, 16,
            callback=lambda a, s, w, c: events.append(('watch', a))
        )
        
        # Simulate execution
        engine.trigger_hook(0x1000, HookType.INSTRUCTION, {})
        engine.check_watchpoint(0x2008, 4, True, {})
        
        assert ('hook', 0x1000) in events
        assert ('watch', 0x2008) in events
        
        stats = engine.get_statistics()
        assert stats['total_hooks'] == 1
        assert stats['total_patches'] == 1
        assert stats['total_watchpoints'] == 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
