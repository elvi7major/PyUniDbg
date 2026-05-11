"""
PyUniDbg Ghidra Script - Server for PyUniDbg integration.

Load this script in Ghidra's Script Manager to enable communication with PyUniDbg.

Usage in Ghidra:
    Window -> Script Manager -> Select this script -> Run

The server will start listening on port 18001 (default).
PyUniDbg can then connect using GhidraBridge.

Requires: Ghidrathon or pyhidra for Python 3 support
"""

# Ghidra imports (available when running in Ghidra)
try:
    from ghidra.program.model.symbol import SymbolType
    from ghidra.program.model.listing import Function
    from ghidra.program.flatapi import FlatProgramAPI
    from ghidra.util.task import TaskMonitor
    GHIDRA_AVAILABLE = True
except ImportError:
    GHIDRA_AVAILABLE = False
    print("[PyUniDbg] Warning: Ghidra API not available, running in standalone mode")

import json
import socket
import struct
import threading
import logging
from typing import Dict, Any, List, Optional
from enum import Enum

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("PyUniDbg.Ghidra")


class MessageType(Enum):
    """Message types matching PyUniDbg Ghidra protocol."""
    PING = "ping"
    GET_PROGRAM_INFO = "get_program_info"
    GET_SYMBOLS = "get_symbols"
    GET_FUNCTIONS = "get_functions"
    GET_DATA_TYPES = "get_data_types"
    GET_MEMORY = "get_memory"
    GET_REFERENCES = "get_references"
    GET_DECOMPILE = "get_decompile"
    GET_DISASSEMBLY = "get_disassembly"
    SET_SYMBOL = "set_symbol"
    SET_COMMENT = "set_comment"
    CREATE_FUNCTION = "create_function"
    SET_DATA_TYPE = "set_data_type"
    HIGHLIGHT = "highlight"
    DATA = "data"
    ERROR = "error"


class PyUniDbgGhidraServer:
    """
    TCP server for PyUniDbg communication with Ghidra.
    """
    
    DEFAULT_PORT = 18001
    
    def __init__(self, port: int = DEFAULT_PORT):
        self.port = port
        self.socket: Optional[socket.socket] = None
        self.client: Optional[socket.socket] = None
        self.running = False
        self.thread: Optional[threading.Thread] = None
        
        # Ghidra API reference (set when running in Ghidra)
        self.flat_api = None
        self.current_program = None
        
    def start(self) -> bool:
        """Start the server."""
        if self.running:
            logger.warning("Server already running")
            return False
        
        # Get Ghidra program reference
        if GHIDRA_AVAILABLE:
            try:
                # These are available as globals in Ghidra scripts
                self.current_program = currentProgram  # noqa: F821
                self.flat_api = FlatProgramAPI(self.current_program)
            except NameError:
                logger.warning("Ghidra program not available")
        
        try:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.socket.bind(("0.0.0.0", self.port))
            self.socket.listen(1)
            self.socket.settimeout(1.0)
            
            self.running = True
            self.thread = threading.Thread(target=self._server_loop, daemon=True)
            self.thread.start()
            
            logger.info(f"PyUniDbg Ghidra server started on port {self.port}")
            print(f"[PyUniDbg] Server started on port {self.port}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to start server: {e}")
            print(f"[PyUniDbg] Failed to start server: {e}")
            return False
    
    def stop(self) -> None:
        """Stop the server."""
        self.running = False
        
        if self.client:
            try:
                self.client.close()
            except:
                pass
            self.client = None
            
        if self.socket:
            try:
                self.socket.close()
            except:
                pass
            self.socket = None
            
        if self.thread:
            self.thread.join(timeout=2.0)
            self.thread = None
            
        logger.info("PyUniDbg Ghidra server stopped")
        print("[PyUniDbg] Server stopped")
    
    def _server_loop(self) -> None:
        """Main server loop."""
        while self.running:
            try:
                try:
                    client, addr = self.socket.accept()
                    logger.info(f"Client connected from {addr}")
                    print(f"[PyUniDbg] Client connected from {addr}")
                    self.client = client
                    self._handle_client(client)
                except socket.timeout:
                    continue
                    
            except Exception as e:
                if self.running:
                    logger.error(f"Server error: {e}")
    
    def _handle_client(self, client: socket.socket) -> None:
        """Handle client connection."""
        try:
            client.settimeout(None)
            
            while self.running:
                # Read length-prefixed JSON message
                length_bytes = self._recv_exact(client, 4)
                if not length_bytes:
                    break
                
                length = struct.unpack(">I", length_bytes)[0]
                
                payload_bytes = self._recv_exact(client, length)
                if not payload_bytes:
                    break
                
                try:
                    request = json.loads(payload_bytes.decode("utf-8"))
                except json.JSONDecodeError:
                    request = {}
                
                msg_type = request.get("type", "")
                payload = request.get("payload", {})
                
                # Handle request
                response = self._handle_request(msg_type, payload)
                
                # Send response
                self._send_response(client, response)
                
        except Exception as e:
            logger.error(f"Client handler error: {e}")
        finally:
            try:
                client.close()
            except:
                pass
            self.client = None
            logger.info("Client disconnected")
            print("[PyUniDbg] Client disconnected")
    
    def _recv_exact(self, sock: socket.socket, size: int) -> Optional[bytes]:
        """Receive exactly size bytes."""
        data = b""
        while len(data) < size:
            try:
                chunk = sock.recv(size - len(data))
                if not chunk:
                    return None
                data += chunk
            except socket.error:
                return None
        return data
    
    def _send_response(self, client: socket.socket, response: Dict[str, Any]) -> None:
        """Send response to client."""
        payload = json.dumps(response).encode("utf-8")
        length = struct.pack(">I", len(payload))
        try:
            client.sendall(length + payload)
        except socket.error as e:
            logger.error(f"Failed to send response: {e}")
    
    def _handle_request(self, msg_type: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Handle incoming request."""
        handlers = {
            "ping": self._handle_ping,
            "get_program_info": self._handle_get_program_info,
            "get_symbols": self._handle_get_symbols,
            "get_functions": self._handle_get_functions,
            "get_memory": self._handle_get_memory,
            "get_decompile": self._handle_get_decompile,
            "set_comment": self._handle_set_comment,
            "set_symbol": self._handle_set_symbol,
            "highlight": self._handle_highlight,
        }
        
        handler = handlers.get(msg_type)
        if handler:
            try:
                return handler(payload)
            except Exception as e:
                logger.error(f"Handler error for {msg_type}: {e}")
                import traceback
                traceback.print_exc()
                return {"status": "error", "message": str(e)}
        else:
            return {"status": "error", "message": f"Unknown message type: {msg_type}"}
    
    # ==================== Request Handlers ====================
    
    def _handle_ping(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Handle ping request."""
        result = {
            "status": "ok",
            "ghidra_available": GHIDRA_AVAILABLE,
        }
        
        if self.current_program:
            result["program"] = self.current_program.getName()
            result["executable_path"] = self.current_program.getExecutablePath()
        
        return result
    
    def _handle_get_program_info(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Get program information."""
        if not self.current_program:
            return {"status": "error", "message": "No program loaded"}
        
        prog = self.current_program
        memory = prog.getMemory()
        
        return {
            "status": "ok",
            "name": prog.getName(),
            "path": prog.getExecutablePath(),
            "language": str(prog.getLanguageID()),
            "compiler": str(prog.getCompilerSpec().getCompilerSpecID()),
            "image_base": hex(prog.getImageBase().getOffset()),
            "min_address": hex(memory.getMinAddress().getOffset()),
            "max_address": hex(memory.getMaxAddress().getOffset()),
        }
    
    def _handle_get_symbols(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Get all symbols from Ghidra."""
        if not self.current_program:
            return {"status": "error", "message": "No program loaded"}
        
        symbols = []
        symbol_table = self.current_program.getSymbolTable()
        
        for sym in symbol_table.getAllSymbols(True):
            sym_type = str(sym.getSymbolType())
            symbols.append({
                "address": hex(sym.getAddress().getOffset()),
                "name": sym.getName(),
                "type": sym_type,
                "is_primary": sym.isPrimary(),
                "namespace": str(sym.getParentNamespace()),
            })
        
        return {"status": "ok", "symbols": symbols}
    
    def _handle_get_functions(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Get all functions from Ghidra."""
        if not self.current_program:
            return {"status": "error", "message": "No program loaded"}
        
        functions = []
        func_manager = self.current_program.getFunctionManager()
        
        for func in func_manager.getFunctions(True):
            functions.append({
                "address": hex(func.getEntryPoint().getOffset()),
                "name": func.getName(),
                "signature": str(func.getSignature()),
                "is_thunk": func.isThunk(),
                "is_external": func.isExternal(),
                "calling_convention": func.getCallingConventionName(),
                "return_type": str(func.getReturnType()),
                "parameter_count": func.getParameterCount(),
            })
        
        return {"status": "ok", "functions": functions}
    
    def _handle_get_memory(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Get memory bytes from Ghidra."""
        if not self.current_program:
            return {"status": "error", "message": "No program loaded"}
        
        address = payload.get("address", 0)
        size = payload.get("size", 0)
        
        if isinstance(address, str):
            address = int(address, 16) if address.startswith("0x") else int(address)
        
        memory = self.current_program.getMemory()
        addr = self.flat_api.toAddr(address)
        
        try:
            data = bytearray(size)
            memory.getBytes(addr, data)
            return {
                "status": "ok",
                "address": hex(address),
                "data": bytes(data).hex(),
            }
        except Exception as e:
            return {"status": "error", "message": f"Failed to read memory: {e}"}
    
    def _handle_get_decompile(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Get decompiled code for a function."""
        if not self.current_program:
            return {"status": "error", "message": "No program loaded"}
        
        address = payload.get("address", 0)
        
        if isinstance(address, str):
            address = int(address, 16) if address.startswith("0x") else int(address)
        
        addr = self.flat_api.toAddr(address)
        func = self.flat_api.getFunctionContaining(addr)
        
        if not func:
            return {"status": "error", "message": "No function at address"}
        
        try:
            from ghidra.app.decompiler import DecompInterface
            
            decompiler = DecompInterface()
            decompiler.openProgram(self.current_program)
            
            results = decompiler.decompileFunction(func, 30, TaskMonitor.DUMMY)
            
            if results.decompileCompleted():
                decomp_func = results.getDecompiledFunction()
                return {
                    "status": "ok",
                    "function_name": func.getName(),
                    "address": hex(address),
                    "c_code": decomp_func.getC(),
                }
            else:
                return {"status": "error", "message": "Decompilation failed"}
                
        except Exception as e:
            return {"status": "error", "message": f"Decompilation error: {e}"}
    
    def _handle_set_comment(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Set comment in Ghidra."""
        if not self.current_program:
            return {"status": "error", "message": "No program loaded"}
        
        address = payload.get("address", 0)
        text = payload.get("text", "")
        comment_type = payload.get("type", "eol")  # eol, pre, post, plate
        
        if isinstance(address, str):
            address = int(address, 16) if address.startswith("0x") else int(address)
        
        from ghidra.program.model.listing import CodeUnit
        
        addr = self.flat_api.toAddr(address)
        
        type_map = {
            "eol": CodeUnit.EOL_COMMENT,
            "pre": CodeUnit.PRE_COMMENT,
            "post": CodeUnit.POST_COMMENT,
            "plate": CodeUnit.PLATE_COMMENT,
        }
        
        cu = self.flat_api.getCodeUnitAt(addr)
        if cu:
            cu.setComment(type_map.get(comment_type, CodeUnit.EOL_COMMENT), text)
            return {"status": "ok"}
        else:
            return {"status": "error", "message": "No code unit at address"}
    
    def _handle_set_symbol(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Set symbol name in Ghidra."""
        if not self.current_program:
            return {"status": "error", "message": "No program loaded"}
        
        address = payload.get("address", 0)
        name = payload.get("name", "")
        
        if isinstance(address, str):
            address = int(address, 16) if address.startswith("0x") else int(address)
        
        addr = self.flat_api.toAddr(address)
        
        try:
            self.flat_api.createLabel(addr, name, True)
            return {"status": "ok"}
        except Exception as e:
            return {"status": "error", "message": f"Failed to create label: {e}"}
    
    def _handle_highlight(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Highlight address in Ghidra."""
        if not self.current_program:
            return {"status": "error", "message": "No program loaded"}
        
        address = payload.get("address", 0)
        color = payload.get("color", 0xFFFF00)
        
        if isinstance(address, str):
            address = int(address, 16) if address.startswith("0x") else int(address)
        
        # Note: Ghidra highlighting is done through the UI, requires different approach
        # This is a placeholder - real implementation would use ColorizingService
        return {"status": "ok", "note": "Highlighting requires UI context"}


# ==================== Global Server Instance ====================

_server: Optional[PyUniDbgGhidraServer] = None


def start_server(port: int = PyUniDbgGhidraServer.DEFAULT_PORT) -> bool:
    """Start the PyUniDbg Ghidra server."""
    global _server
    
    if _server is not None:
        _server.stop()
    
    _server = PyUniDbgGhidraServer(port)
    return _server.start()


def stop_server() -> None:
    """Stop the PyUniDbg Ghidra server."""
    global _server
    
    if _server is not None:
        _server.stop()
        _server = None


def is_running() -> bool:
    """Check if server is running."""
    return _server is not None and _server.running


# ==================== Main Script Entry ====================

if __name__ == "__main__":
    # Running as Ghidra script
    if is_running():
        print("[PyUniDbg] Stopping server...")
        stop_server()
    else:
        print("[PyUniDbg] Starting server...")
        start_server()
        print("[PyUniDbg] Server running. PyUniDbg can now connect on port 18001")
        print("[PyUniDbg] Run this script again to stop the server")
