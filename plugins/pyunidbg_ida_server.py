"""
PyUniDbg IDA Pro Plugin - Server for PyUniDbg integration.

Load this script in IDA Pro to enable communication with PyUniDbg.

Usage in IDA:
    File -> Script file... -> Select this file
    Or run: exec(open("pyunidbg_ida_server.py").read())

The server will start listening on port 13370 (default).
PyUniDbg can then connect using IDABridge.
"""

import idaapi
import idautils
import ida_kernwin
import ida_funcs
import ida_name
import ida_bytes
import ida_segment
import ida_lines
import ida_pro
import idc

import json
import socket
import struct
import threading
import logging
from typing import Dict, Any, List, Tuple, Optional
from enum import Enum

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("PyUniDbg.IDA")


class MessageType(Enum):
    """Message types matching PyUniDbg protocol."""
    # Requests
    PING = 0x01
    GET_SYMBOLS = 0x02
    GET_FUNCTIONS = 0x03
    GET_SEGMENTS = 0x04
    GET_COMMENTS = 0x05
    GET_MEMORY = 0x06
    GET_REGISTERS = 0x07
    
    # Commands
    SET_SYMBOL = 0x10
    SET_COMMENT = 0x11
    SET_FUNCTION = 0x12
    SET_BREAKPOINT = 0x13
    REMOVE_BREAKPOINT = 0x14
    SYNC_MEMORY = 0x15
    SYNC_REGISTERS = 0x16
    HIGHLIGHT_ADDRESS = 0x17
    JUMP_TO_ADDRESS = 0x18
    
    # Responses
    OK = 0x80
    ERROR = 0x81
    DATA = 0x82


class PyUniDbgIDAServer:
    """
    TCP server for PyUniDbg communication.
    
    Runs in a background thread and handles requests from PyUniDbg.
    """
    
    DEFAULT_PORT = 13370
    HEADER_SIZE = 8
    
    def __init__(self, port: int = DEFAULT_PORT):
        self.port = port
        self.socket: Optional[socket.socket] = None
        self.client: Optional[socket.socket] = None
        self.running = False
        self.thread: Optional[threading.Thread] = None
        
    def start(self) -> bool:
        """Start the server."""
        if self.running:
            logger.warning("Server already running")
            return False
            
        try:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.socket.bind(("0.0.0.0", self.port))
            self.socket.listen(1)
            self.socket.settimeout(1.0)  # Allow checking self.running
            
            self.running = True
            self.thread = threading.Thread(target=self._server_loop, daemon=True)
            self.thread.start()
            
            logger.info(f"PyUniDbg IDA server started on port {self.port}")
            ida_kernwin.msg(f"[PyUniDbg] Server started on port {self.port}\n")
            return True
            
        except Exception as e:
            logger.error(f"Failed to start server: {e}")
            ida_kernwin.msg(f"[PyUniDbg] Failed to start server: {e}\n")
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
            
        logger.info("PyUniDbg IDA server stopped")
        ida_kernwin.msg("[PyUniDbg] Server stopped\n")
    
    def _server_loop(self) -> None:
        """Main server loop."""
        while self.running:
            try:
                # Accept connection
                try:
                    client, addr = self.socket.accept()
                    logger.info(f"Client connected from {addr}")
                    ida_kernwin.msg(f"[PyUniDbg] Client connected from {addr}\n")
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
                # Read header
                header = self._recv_exact(client, self.HEADER_SIZE)
                if not header:
                    break
                    
                msg_type_val, length = struct.unpack(">II", header)
                
                try:
                    msg_type = MessageType(msg_type_val)
                except ValueError:
                    logger.warning(f"Unknown message type: {msg_type_val}")
                    continue
                
                # Read payload
                payload_bytes = self._recv_exact(client, length)
                if not payload_bytes:
                    break
                    
                try:
                    payload = json.loads(payload_bytes.decode("utf-8"))
                except json.JSONDecodeError:
                    payload = {}
                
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
            ida_kernwin.msg("[PyUniDbg] Client disconnected\n")
    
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
        header = struct.pack(">II", MessageType.DATA.value, len(payload))
        try:
            client.sendall(header + payload)
        except socket.error as e:
            logger.error(f"Failed to send response: {e}")
    
    def _handle_request(self, msg_type: MessageType, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Handle incoming request."""
        handlers = {
            MessageType.PING: self._handle_ping,
            MessageType.GET_SYMBOLS: self._handle_get_symbols,
            MessageType.GET_FUNCTIONS: self._handle_get_functions,
            MessageType.GET_SEGMENTS: self._handle_get_segments,
            MessageType.GET_COMMENTS: self._handle_get_comments,
            MessageType.GET_MEMORY: self._handle_get_memory,
            MessageType.SET_COMMENT: self._handle_set_comment,
            MessageType.SET_SYMBOL: self._handle_set_symbol,
            MessageType.HIGHLIGHT_ADDRESS: self._handle_highlight,
            MessageType.JUMP_TO_ADDRESS: self._handle_jump,
            MessageType.SET_BREAKPOINT: self._handle_set_breakpoint,
            MessageType.REMOVE_BREAKPOINT: self._handle_remove_breakpoint,
        }
        
        handler = handlers.get(msg_type)
        if handler:
            try:
                response = handler(payload)
            except Exception as e:
                logger.error(f"Handler error for {msg_type}: {e}")
                response = {"status": "error", "message": str(e)}
        else:
            response = {"status": "error", "message": f"Unknown message type: {msg_type}"}
        
        # Echo back request_id for response matching
        if "request_id" in payload:
            response["request_id"] = payload["request_id"]
        
        return response
    
    # ==================== Request Handlers ====================
    
    def _handle_ping(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Handle ping request."""
        result = {"status": "ok"}
        
        # These calls must be done in main thread
        def get_ida_info():
            result["ida_version"] = idaapi.get_kernel_version()
            result["database"] = idaapi.get_input_file_path()
        
        idaapi.execute_sync(get_ida_info, idaapi.MFF_READ)
        return result
    
    def _handle_get_symbols(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Get all symbols from IDA."""
        symbols = []
        
        def collect_symbols():
            # Named locations
            for ea, name in idautils.Names():
                sym_type = "unknown"
                if ida_funcs.get_func(ea):
                    sym_type = "function"
                elif ida_bytes.is_data(ida_bytes.get_flags(ea)):
                    sym_type = "data"
                elif ida_bytes.is_code(ida_bytes.get_flags(ea)):
                    sym_type = "code"
                    
                symbols.append({
                    "address": hex(ea),
                    "name": name,
                    "type": sym_type,
                })
            
            # Imports
            nimps = idaapi.get_import_module_qty()
            for i in range(nimps):
                module_name = idaapi.get_import_module_name(i)
                
                def imp_cb(ea, name, ordinal):
                    if name:
                        symbols.append({
                            "address": hex(ea),
                            "name": name,
                            "type": "import",
                            "library": module_name,
                        })
                    return True
                
                idaapi.enum_import_names(i, imp_cb)
        
        idaapi.execute_sync(collect_symbols, idaapi.MFF_READ)
        return {"status": "ok", "symbols": symbols}
    
    def _handle_get_functions(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Get all functions from IDA."""
        functions = []
        
        def collect_functions():
            for ea in idautils.Functions():
                func = ida_funcs.get_func(ea)
                if func:
                    name = ida_funcs.get_func_name(ea)
                    functions.append({
                        "address": hex(ea),
                        "name": name,
                        "end_address": hex(func.end_ea),
                        "size": func.end_ea - ea,
                        "is_thunk": bool(func.flags & ida_funcs.FUNC_THUNK),
                        "is_library": bool(func.flags & ida_funcs.FUNC_LIB),
                    })
        
        idaapi.execute_sync(collect_functions, idaapi.MFF_READ)
        return {"status": "ok", "functions": functions}
    
    def _handle_get_segments(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Get all segments from IDA."""
        segments = []
        
        def collect_segments():
            for seg in idautils.Segments():
                segment = ida_segment.getseg(seg)
                if segment:
                    perms = ""
                    if segment.perm & ida_segment.SEGPERM_READ:
                        perms += "r"
                    if segment.perm & ida_segment.SEGPERM_WRITE:
                        perms += "w"
                    if segment.perm & ida_segment.SEGPERM_EXEC:
                        perms += "x"
                        
                    segments.append({
                        "start": hex(segment.start_ea),
                        "end": hex(segment.end_ea),
                        "name": ida_segment.get_segm_name(segment),
                        "permissions": perms,
                        "class": ida_segment.get_segm_class(segment),
                    })
        
        idaapi.execute_sync(collect_segments, idaapi.MFF_READ)
        return {"status": "ok", "segments": segments}
    
    def _handle_get_comments(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Get comments from IDA."""
        comments = []
        
        # Get comments from specified range or all
        start = payload.get("start")
        end = payload.get("end")
        
        if start is not None and end is not None:
            if isinstance(start, str):
                start = int(start, 16) if start.startswith("0x") else int(start)
            if isinstance(end, str):
                end = int(end, 16) if end.startswith("0x") else int(end)
            
            def collect_comments():
                for ea in range(start, end):
                    cmt = idc.get_cmt(ea, 0)  # Regular comment
                    if cmt:
                        comments.append({
                            "address": hex(ea),
                            "text": cmt,
                            "type": "regular",
                        })
                    cmt = idc.get_cmt(ea, 1)  # Repeatable comment
                    if cmt:
                        comments.append({
                            "address": hex(ea),
                            "text": cmt,
                            "type": "repeatable",
                        })
            
            idaapi.execute_sync(collect_comments, idaapi.MFF_READ)
        
        return {"status": "ok", "comments": comments}
    
    def _handle_get_memory(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Get memory bytes from IDA."""
        address = payload.get("address", 0)
        size = payload.get("size", 0)
        
        if isinstance(address, str):
            address = int(address, 16) if address.startswith("0x") else int(address)
        
        result = {"status": "error", "message": "Failed to read memory"}
        
        def read_memory():
            nonlocal result
            data = ida_bytes.get_bytes(address, size)
            if data:
                result = {
                    "status": "ok",
                    "address": hex(address),
                    "data": data.hex(),
                }
        
        idaapi.execute_sync(read_memory, idaapi.MFF_READ)
        return result
    
    def _handle_set_comment(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Set comment in IDA."""
        address = payload.get("address", 0)
        text = payload.get("text", "")
        comment_type = payload.get("type", "regular")
        
        if isinstance(address, str):
            address = int(address, 16) if address.startswith("0x") else int(address)
        
        # Run in main thread
        def do_set_comment():
            if comment_type == "repeatable":
                idc.set_cmt(address, text, 1)
            else:
                idc.set_cmt(address, text, 0)
        
        idaapi.execute_sync(do_set_comment, idaapi.MFF_WRITE)
        
        return {"status": "ok"}
    
    def _handle_set_symbol(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Set symbol name in IDA."""
        address = payload.get("address", 0)
        name = payload.get("name", "")
        
        if isinstance(address, str):
            address = int(address, 16) if address.startswith("0x") else int(address)
        
        def do_set_name():
            ida_name.set_name(address, name, ida_name.SN_NOWARN)
        
        idaapi.execute_sync(do_set_name, idaapi.MFF_WRITE)
        
        return {"status": "ok"}
    
    def _handle_highlight(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Highlight address in IDA."""
        address = payload.get("address", 0)
        color = payload.get("color", 0xFFFF00)  # Yellow default
        
        if isinstance(address, str):
            address = int(address, 16) if address.startswith("0x") else int(address)
        
        def do_highlight():
            idc.set_color(address, idc.CIC_ITEM, color)
        
        idaapi.execute_sync(do_highlight, idaapi.MFF_WRITE)
        
        return {"status": "ok"}
    
    def _handle_jump(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Jump to address in IDA."""
        address = payload.get("address", 0)
        
        if isinstance(address, str):
            address = int(address, 16) if address.startswith("0x") else int(address)
        
        def do_jump():
            idaapi.jumpto(address)
        
        idaapi.execute_sync(do_jump, idaapi.MFF_FAST)
        
        return {"status": "ok"}
    
    def _handle_set_breakpoint(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Set breakpoint in IDA debugger."""
        address = payload.get("address", 0)
        
        if isinstance(address, str):
            address = int(address, 16) if address.startswith("0x") else int(address)
        
        def do_set_bp():
            idc.add_bpt(address)
        
        idaapi.execute_sync(do_set_bp, idaapi.MFF_WRITE)
        
        return {"status": "ok"}
    
    def _handle_remove_breakpoint(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Remove breakpoint from IDA debugger."""
        address = payload.get("address", 0)
        
        if isinstance(address, str):
            address = int(address, 16) if address.startswith("0x") else int(address)
        
        def do_del_bp():
            idc.del_bpt(address)
        
        idaapi.execute_sync(do_del_bp, idaapi.MFF_WRITE)
        
        return {"status": "ok"}


# ==================== Global Server Instance ====================

_server: Optional[PyUniDbgIDAServer] = None


def start_server(port: int = PyUniDbgIDAServer.DEFAULT_PORT) -> bool:
    """Start the PyUniDbg IDA server."""
    global _server
    
    if _server is not None:
        _server.stop()
    
    _server = PyUniDbgIDAServer(port)
    return _server.start()


def stop_server() -> None:
    """Stop the PyUniDbg IDA server."""
    global _server
    
    if _server is not None:
        _server.stop()
        _server = None


def is_running() -> bool:
    """Check if server is running."""
    return _server is not None and _server.running


# ==================== IDA Plugin Registration ====================

class PyUniDbgPlugin(idaapi.plugin_t):
    """IDA plugin for PyUniDbg integration."""
    
    flags = idaapi.PLUGIN_KEEP
    comment = "PyUniDbg Integration Server"
    help = "Provides communication bridge between IDA and PyUniDbg"
    wanted_name = "PyUniDbg"
    wanted_hotkey = "Ctrl-Shift-P"
    
    def init(self):
        """Initialize plugin."""
        logger.info("PyUniDbg plugin initialized")
        return idaapi.PLUGIN_OK
    
    def run(self, arg):
        """Run plugin (toggle server)."""
        if is_running():
            stop_server()
        else:
            start_server()
    
    def term(self):
        """Terminate plugin."""
        stop_server()


def PLUGIN_ENTRY():
    """Plugin entry point."""
    return PyUniDbgPlugin()


# ==================== Standalone Script Mode ====================

if __name__ == "__main__":
    # Running as script (File -> Script file...)
    if is_running():
        ida_kernwin.msg("[PyUniDbg] Stopping server...\n")
        stop_server()
    else:
        ida_kernwin.msg("[PyUniDbg] Starting server...\n")
        start_server()
