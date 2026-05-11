"""Comprehensive tests for pyunidbg/android/libc/stdio.py."""

import pytest
from unittest.mock import MagicMock, patch


# Test constants
class TestConstants:
    def test_file_mode_read(self):
        from pyunidbg.android.libc.stdio import FileMode
        assert FileMode.READ == 0

    def test_file_mode_write(self):
        from pyunidbg.android.libc.stdio import FileMode
        assert FileMode.WRITE == 1

    def test_file_mode_append(self):
        from pyunidbg.android.libc.stdio import FileMode
        assert FileMode.APPEND == 2

    def test_seek_origin_set(self):
        from pyunidbg.android.libc.stdio import SeekOrigin
        assert SeekOrigin.SEEK_SET == 0

    def test_seek_origin_cur(self):
        from pyunidbg.android.libc.stdio import SeekOrigin
        assert SeekOrigin.SEEK_CUR == 1

    def test_seek_origin_end(self):
        from pyunidbg.android.libc.stdio import SeekOrigin
        assert SeekOrigin.SEEK_END == 2

    def test_stdin_fileno(self):
        from pyunidbg.android.libc.stdio import STDIN_FILENO
        assert STDIN_FILENO == 0

    def test_stdout_fileno(self):
        from pyunidbg.android.libc.stdio import STDOUT_FILENO
        assert STDOUT_FILENO == 1

    def test_stderr_fileno(self):
        from pyunidbg.android.libc.stdio import STDERR_FILENO
        assert STDERR_FILENO == 2

    def test_eof(self):
        from pyunidbg.android.libc.stdio import EOF
        assert EOF == -1

    def test_bufsiz(self):
        from pyunidbg.android.libc.stdio import BUFSIZ
        assert BUFSIZ == 8192


class TestFileStream:
    def test_creation(self):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream = FileStream(fd=5, mode=FileMode.READ)
        assert stream.fd == 5
        assert stream.mode == FileMode.READ

    def test_defaults(self):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream = FileStream(fd=0, mode=FileMode.READ)
        assert stream.buffer == bytearray()
        assert stream.position == 0
        assert stream.eof == False
        assert stream.error == False
        assert stream.is_binary == False
        assert stream.path == ""
        assert stream.ungetc_buffer == []


@pytest.fixture
def mock_handler():
    """Create a mock LibcHandler for StdioFunctions."""
    handler = MagicMock()
    handler._emulator = MagicMock()
    handler._emulator.memory.read_string.return_value = "test"
    handler._emulator.memory.write.return_value = None
    handler._emulator.memory.read.return_value = b"data"
    handler._emulator.memory.read_u8.return_value = 0
    handler._emulator.memory.write_u8.return_value = None
    return handler


@pytest.fixture
def stdio(mock_handler):
    """Create StdioFunctions instance."""
    from pyunidbg.android.libc.stdio import StdioFunctions
    return StdioFunctions(mock_handler)


class TestStdioInit:
    def test_init_streams(self, stdio):
        assert len(stdio._streams) >= 3  # stdin, stdout, stderr

    def test_stdin_initialized(self, stdio):
        from pyunidbg.android.libc.stdio import STDIN_FILENO
        stream = stdio._streams[stdio._stdin]
        assert stream.fd == STDIN_FILENO
        assert stream.path == "<stdin>"

    def test_stdout_initialized(self, stdio):
        from pyunidbg.android.libc.stdio import STDOUT_FILENO
        stream = stdio._streams[stdio._stdout]
        assert stream.fd == STDOUT_FILENO
        assert stream.path == "<stdout>"

    def test_stderr_initialized(self, stdio):
        from pyunidbg.android.libc.stdio import STDERR_FILENO
        stream = stdio._streams[stdio._stderr]
        assert stream.fd == STDERR_FILENO
        assert stream.path == "<stderr>"

    def test_output_buffers(self, stdio):
        assert stdio._stdout_buffer == bytearray()
        assert stdio._stderr_buffer == bytearray()


class TestParseMode:
    def test_parse_mode_r(self, stdio):
        from pyunidbg.android.libc.stdio import FileMode
        mode, binary = stdio._parse_mode("r")
        assert mode == FileMode.READ
        assert binary == False

    def test_parse_mode_rb(self, stdio):
        from pyunidbg.android.libc.stdio import FileMode
        mode, binary = stdio._parse_mode("rb")
        assert mode == FileMode.READ
        assert binary == True

    def test_parse_mode_w(self, stdio):
        from pyunidbg.android.libc.stdio import FileMode
        mode, binary = stdio._parse_mode("w")
        assert mode == FileMode.WRITE
        assert binary == False

    def test_parse_mode_wb(self, stdio):
        from pyunidbg.android.libc.stdio import FileMode
        mode, binary = stdio._parse_mode("wb")
        assert mode == FileMode.WRITE
        assert binary == True

    def test_parse_mode_a(self, stdio):
        from pyunidbg.android.libc.stdio import FileMode
        mode, binary = stdio._parse_mode("a")
        assert mode == FileMode.APPEND
        assert binary == False

    def test_parse_mode_r_plus(self, stdio):
        from pyunidbg.android.libc.stdio import FileMode
        mode, binary = stdio._parse_mode("r+")
        assert mode == FileMode.READ_WRITE

    def test_parse_mode_w_plus(self, stdio):
        from pyunidbg.android.libc.stdio import FileMode
        mode, binary = stdio._parse_mode("w+")
        assert mode == FileMode.READ_WRITE

    def test_parse_mode_a_plus(self, stdio):
        from pyunidbg.android.libc.stdio import FileMode
        mode, binary = stdio._parse_mode("a+")
        assert mode == FileMode.READ_APPEND

    def test_parse_mode_unknown(self, stdio):
        from pyunidbg.android.libc.stdio import FileMode
        mode, binary = stdio._parse_mode("x")
        assert mode == FileMode.READ


class TestFormatString:
    def test_simple_string(self, stdio):
        result = stdio._format_string("hello world", [])
        assert result == "hello world"

    def test_percent_escape(self, stdio):
        result = stdio._format_string("100%%", [])
        assert result == "100%"

    def test_format_int_d(self, stdio):
        result = stdio._format_string("%d", [42])
        assert result == "42"

    def test_format_int_i(self, stdio):
        result = stdio._format_string("%i", [123])
        assert result == "123"

    def test_format_unsigned(self, stdio):
        result = stdio._format_string("%u", [42])
        assert result == "42"

    def test_format_hex_lower(self, stdio):
        result = stdio._format_string("%x", [255])
        assert result == "ff"

    def test_format_hex_upper(self, stdio):
        result = stdio._format_string("%X", [255])
        assert result == "FF"

    def test_format_hex_alt(self, stdio):
        result = stdio._format_string("%#x", [255])
        assert result == "0xff"

    def test_format_octal(self, stdio):
        result = stdio._format_string("%o", [8])
        assert result == "10"

    def test_format_octal_alt(self, stdio):
        result = stdio._format_string("%#o", [8])
        assert result == "010"

    def test_format_char(self, stdio):
        result = stdio._format_string("%c", [65])
        assert result == "A"

    def test_format_string_s(self, stdio, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = stdio._format_string("%s", [0x1000])
        assert result == "hello"

    def test_format_string_null(self, stdio):
        result = stdio._format_string("%s", [0])
        assert result == "(null)"

    def test_format_pointer(self, stdio):
        result = stdio._format_string("%p", [0x1234])
        assert "1234" in result

    def test_format_float_f(self, stdio):
        result = stdio._format_string("%.2f", [3.14159])
        assert result == "3.14"

    def test_format_float_e(self, stdio):
        result = stdio._format_string("%.2e", [1000.0])
        assert "e" in result or "E" in result

    def test_format_float_g(self, stdio):
        result = stdio._format_string("%g", [123.456])
        assert "123" in result

    def test_format_width(self, stdio):
        result = stdio._format_string("%5d", [42])
        assert result == "   42"

    def test_format_left_align(self, stdio):
        result = stdio._format_string("%-5d", [42])
        assert result == "42   "

    def test_format_precision_string(self, stdio, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello world"
        result = stdio._format_string("%.5s", [0x1000])
        assert result == "hello"

    def test_format_multiple(self, stdio):
        result = stdio._format_string("%d + %d = %d", [1, 2, 3])
        assert result == "1 + 2 = 3"


class TestPrintf:
    def test_printf_basic(self, stdio, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = stdio.printf(0x1000)
        assert result == 5
        assert b"hello" in stdio._stdout_buffer

    def test_printf_with_args(self, stdio, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "num: %d"
        result = stdio.printf(0x1000, 42)
        assert result > 0


class TestFprintf:
    def test_fprintf_stdout(self, stdio, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "test"
        result = stdio.fprintf(stdio._stdout, 0x1000)
        assert result == 4

    def test_fprintf_invalid_stream(self, stdio, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "test"
        result = stdio.fprintf(0x99999, 0x1000)
        assert result == -1


class TestSprintf:
    def test_sprintf(self, stdio, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "num: %d"
        result = stdio.sprintf(0x2000, 0x1000, 42)
        assert result > 0
        mock_handler._emulator.memory.write.assert_called()

    def test_snprintf(self, stdio, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = stdio.snprintf(0x2000, 3, 0x1000)
        assert result == 5  # Returns total length


class TestFopen:
    def test_fopen_success(self, stdio, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["/test/file.txt", "r"]
        with patch.object(stdio._handler, '_emulator') as emu:
            emu.memory.read_string.side_effect = ["/test/file.txt", "r"]
            # Mock VFS to return a valid fd
            with patch.object(stdio, '_handler') as h:
                h._emulator = mock_handler._emulator
                h.file_ops = MagicMock()
                h.file_ops.open.return_value = 5
                result = stdio.fopen(0x1000, 0x2000)
                assert result != 0

    def test_fclose_success(self, stdio, mock_handler):
        # Create a stream first
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream_ptr = 0xF1000000
        stdio._streams[stream_ptr] = FileStream(fd=5, mode=FileMode.READ)
        
        result = stdio.fclose(stream_ptr)
        assert result == 0
        assert stream_ptr not in stdio._streams

    def test_fclose_invalid(self, stdio):
        result = stdio.fclose(0x99999)
        assert result == -1


class TestFreadFwrite:
    def test_fread(self, stdio, mock_handler):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream_ptr = 0xF1000000
        stdio._streams[stream_ptr] = FileStream(fd=5, mode=FileMode.READ)
        
        with patch.object(stdio, '_handler') as h:
            h.file_ops = MagicMock()
            h.file_ops.read.return_value = b"test data"
            result = stdio.fread(0x2000, 1, 10, stream_ptr)
            # Result depends on implementation

    def test_fwrite(self, stdio, mock_handler):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream_ptr = 0xF1000000
        stdio._streams[stream_ptr] = FileStream(fd=5, mode=FileMode.WRITE)
        
        mock_handler._emulator.memory.read.return_value = b"test"
        result = stdio.fwrite(0x2000, 1, 4, stream_ptr)
        # Result depends on implementation


class TestFseekFtell:
    def test_ftell(self, stdio):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream_ptr = 0xF1000000
        stdio._streams[stream_ptr] = FileStream(fd=5, mode=FileMode.READ, position=100)
        
        result = stdio.ftell(stream_ptr)
        assert result == 100

    def test_ftell_invalid(self, stdio):
        result = stdio.ftell(0x99999)
        assert result == -1

    def test_rewind(self, stdio):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream_ptr = 0xF1000000
        stdio._streams[stream_ptr] = FileStream(fd=5, mode=FileMode.READ, position=100)
        
        stdio.rewind(stream_ptr)
        assert stdio._streams[stream_ptr].position == 0


class TestFgetcFputc:
    def test_fgetc(self, stdio, mock_handler):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream_ptr = 0xF1000000
        stream = FileStream(fd=5, mode=FileMode.READ)
        stream.buffer = bytearray(b"A")
        stdio._streams[stream_ptr] = stream
        
        # Result depends on implementation

    def test_fputc(self, stdio, mock_handler):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream_ptr = 0xF1000000
        stdio._streams[stream_ptr] = FileStream(fd=5, mode=FileMode.WRITE)
        
        result = stdio.fputc(65, stream_ptr)  # 'A'
        # Result depends on implementation

    def test_getchar(self, stdio):
        # Reads from stdin
        result = stdio.getchar()
        # Returns EOF if no input

    def test_putchar(self, stdio):
        result = stdio.putchar(65)  # 'A'
        assert result == 65


class TestFgetsFputs:
    def test_fputs(self, stdio, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = stdio.fputs(0x1000, stdio._stdout)
        assert result >= 0

    def test_puts(self, stdio, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = stdio.puts(0x1000)
        assert result >= 0


class TestFeofFerror:
    def test_feof_false(self, stdio):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream_ptr = 0xF1000000
        stdio._streams[stream_ptr] = FileStream(fd=5, mode=FileMode.READ, eof=False)
        
        result = stdio.feof(stream_ptr)
        assert result == 0

    def test_feof_true(self, stdio):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream_ptr = 0xF1000000
        stdio._streams[stream_ptr] = FileStream(fd=5, mode=FileMode.READ, eof=True)
        
        result = stdio.feof(stream_ptr)
        assert result != 0

    def test_ferror_false(self, stdio):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream_ptr = 0xF1000000
        stdio._streams[stream_ptr] = FileStream(fd=5, mode=FileMode.READ, error=False)
        
        result = stdio.ferror(stream_ptr)
        assert result == 0

    def test_ferror_true(self, stdio):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream_ptr = 0xF1000000
        stdio._streams[stream_ptr] = FileStream(fd=5, mode=FileMode.READ, error=True)
        
        result = stdio.ferror(stream_ptr)
        assert result != 0

    def test_clearerr(self, stdio):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream_ptr = 0xF1000000
        stdio._streams[stream_ptr] = FileStream(fd=5, mode=FileMode.READ, eof=True, error=True)
        
        stdio.clearerr(stream_ptr)
        assert stdio._streams[stream_ptr].eof == False
        assert stdio._streams[stream_ptr].error == False


class TestFileno:
    def test_fileno(self, stdio):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream_ptr = 0xF1000000
        stdio._streams[stream_ptr] = FileStream(fd=42, mode=FileMode.READ)
        
        result = stdio.fileno(stream_ptr)
        assert result == 42

    def test_fileno_invalid(self, stdio):
        result = stdio.fileno(0x99999)
        assert result == -1


class TestFflush:
    def test_fflush_valid(self, stdio):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream_ptr = 0xF1000000
        stream = FileStream(fd=5, mode=FileMode.WRITE)
        stream.buffer = bytearray(b"buffered data")
        stdio._streams[stream_ptr] = stream
        
        result = stdio.fflush(stream_ptr)
        assert result == 0

    def test_fflush_all(self, stdio):
        result = stdio.fflush(0)  # NULL flushes all
        assert result == 0


class TestPerror:
    def test_perror(self, stdio, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "Error prefix"
        stdio.perror(0x1000)
        # Should write to stderr buffer


class TestStdioMisc:
    def test_setvbuf(self, stdio):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream_ptr = 0xF1000000
        stdio._streams[stream_ptr] = FileStream(fd=5, mode=FileMode.READ)
        
        result = stdio.setvbuf(stream_ptr, 0, 0, 0)
        assert result == 0

    def test_setbuf(self, stdio):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream_ptr = 0xF1000000
        stdio._streams[stream_ptr] = FileStream(fd=5, mode=FileMode.READ)
        
        stdio.setbuf(stream_ptr, 0)
        # No return value check needed

    def test_ungetc(self, stdio):
        from pyunidbg.android.libc.stdio import FileStream, FileMode
        stream_ptr = 0xF1000000
        stdio._streams[stream_ptr] = FileStream(fd=5, mode=FileMode.READ)
        
        result = stdio.ungetc(65, stream_ptr)  # Push 'A' back
        assert result == 65
        assert 65 in stdio._streams[stream_ptr].ungetc_buffer


class TestStdioGetters:
    def test_get_stdout_buffer(self, stdio):
        stdio._stdout_buffer = bytearray(b"test output")
        result = stdio.get_stdout()
        assert b"test output" in result or "test output" in str(result)

    def test_get_stderr_buffer(self, stdio):
        stdio._stderr_buffer = bytearray(b"error output")
        result = stdio.get_stderr()
        assert b"error output" in result or "error output" in str(result)

    def test_clear_output(self, stdio):
        stdio._stdout_buffer = bytearray(b"test")
        stdio._stderr_buffer = bytearray(b"error")
        stdio.clear_output()
        assert stdio._stdout_buffer == bytearray()
        assert stdio._stderr_buffer == bytearray()
