"""Example: Basic usage of PyUniDbg."""

from pyunidbg import AndroidEmulator

def main():
    # Create an Android emulator
    emu = AndroidEmulator(arch="arm64", api_level=29)
    
    print(f"Emulator created: {emu}")
    print(f"Architecture: {emu.arch}")
    print(f"Pointer size: {emu.pointer_size} bytes")
    
    # Show memory map
    print("\nMemory map:")
    print(emu.memory.dump_maps())
    
    # Allocate and write some memory
    addr = emu.memory.allocate(0x1000)
    emu.memory.write_string(addr, "Hello, PyUniDbg!")
    
    # Read it back
    string = emu.memory.read_string(addr)
    print(f"\nWrote and read string: {string!r}")
    
    # Show hex dump
    print(f"\nHex dump at {addr:#x}:")
    print(emu.hexdump(addr, 32))
    
    # Create a JNI string
    jstring = emu.jni.new_string_utf("Test JNI String")
    print(f"\nCreated jstring: {jstring:#x}")
    print(f"String value: {emu.jni.get_string_utf(jstring)!r}")
    
    # Show CPU state
    print(f"\nCPU State:")
    print(emu.cpu)


if __name__ == "__main__":
    main()
