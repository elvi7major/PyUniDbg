"""
Comprehensive tests for pyunidbg.android.libc.string module.
Tests string manipulation functions.
"""

import pytest
from unittest.mock import MagicMock, patch


# ==================== Fixtures ====================

@pytest.fixture
def mock_handler():
    """Create mock libc handler."""
    handler = MagicMock()
    
    # Mock emulator
    mock_emulator = MagicMock()
    mock_memory = MagicMock()
    
    # Default return value - tests can override
    mock_memory.read_string = MagicMock(return_value="")
    mock_memory.write = MagicMock()
    
    mock_emulator.memory = mock_memory
    handler._emulator = mock_emulator
    
    return handler


@pytest.fixture
def string_funcs(mock_handler):
    """Create StringFunctions instance."""
    from pyunidbg.android.libc.string import StringFunctions
    funcs = StringFunctions(mock_handler)
    return funcs


# ==================== StringFunctions Creation Tests ====================

class TestStringFunctionsCreation:
    def test_creation(self, mock_handler):
        from pyunidbg.android.libc.string import StringFunctions
        funcs = StringFunctions(mock_handler)
        assert funcs._handler == mock_handler

    def test_strtok_state_initialized(self, mock_handler):
        from pyunidbg.android.libc.string import StringFunctions
        funcs = StringFunctions(mock_handler)
        assert funcs._strtok_ptr == 0

    def test_errno_messages_initialized(self, mock_handler):
        from pyunidbg.android.libc.string import StringFunctions
        funcs = StringFunctions(mock_handler)
        assert len(funcs._errno_messages) > 0
        assert 0 in funcs._errno_messages  # Success


# ==================== strlen Tests ====================

class TestStrlen:
    def test_strlen_empty(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = ""
        result = string_funcs.strlen(0x1000)
        assert result == 0

    def test_strlen_null_ptr(self, string_funcs):
        result = string_funcs.strlen(0)
        assert result == 0

    def test_strlen_short_string(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = string_funcs.strlen(0x1000)
        assert result == 5

    def test_strlen_long_string(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "a" * 100
        result = string_funcs.strlen(0x1000)
        assert result == 100


class TestStrnlen:
    def test_strnlen_null_ptr(self, string_funcs):
        result = string_funcs.strnlen(0, 10)
        assert result == 0

    def test_strnlen_short_string(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = string_funcs.strnlen(0x1000, 10)
        assert result == 5

    def test_strnlen_bounded(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello world"
        result = string_funcs.strnlen(0x1000, 5)
        assert result == 5


# ==================== strcpy Tests ====================

class TestStrcpy:
    def test_strcpy_basic(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = string_funcs.strcpy(0x2000, 0x1000)
        assert result == 0x2000

    def test_strcpy_empty(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = ""
        result = string_funcs.strcpy(0x2000, 0x1000)
        assert result == 0x2000


class TestStrncpy:
    def test_strncpy_basic(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = string_funcs.strncpy(0x2000, 0x1000, 10)
        assert result == 0x2000

    def test_strncpy_truncated(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = string_funcs.strncpy(0x2000, 0x1000, 3)
        assert result == 0x2000


class TestStpcpy:
    def test_stpcpy_returns_end(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = string_funcs.stpcpy(0x2000, 0x1000)
        assert result == 0x2000 + 5


class TestStrlcpy:
    def test_strlcpy_normal(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = string_funcs.strlcpy(0x2000, 0x1000, 10)
        assert result == 5

    def test_strlcpy_zero_size(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = string_funcs.strlcpy(0x2000, 0x1000, 0)
        assert result == 5


# ==================== strcat Tests ====================

class TestStrcat:
    def test_strcat_basic(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["hello", "world"]
        result = string_funcs.strcat(0x2000, 0x1000)
        assert result == 0x2000


class TestStrncat:
    def test_strncat_basic(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["hello", "world"]
        result = string_funcs.strncat(0x2000, 0x1000, 3)
        assert result == 0x2000


class TestStrlcat:
    def test_strlcat_basic(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["hello", "world"]
        result = string_funcs.strlcat(0x2000, 0x1000, 20)
        assert result == 10  # len("hello") + len("world")

    def test_strlcat_size_too_small(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["hello", "world"]
        result = string_funcs.strlcat(0x2000, 0x1000, 3)
        assert result == 3 + 5  # size + len("world")


# ==================== strcmp Tests ====================

class TestStrcmp:
    def test_strcmp_equal(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["hello", "hello"]
        result = string_funcs.strcmp(0x1000, 0x2000)
        assert result == 0

    def test_strcmp_less(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["abc", "def"]
        result = string_funcs.strcmp(0x1000, 0x2000)
        assert result == -1

    def test_strcmp_greater(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["xyz", "abc"]
        result = string_funcs.strcmp(0x1000, 0x2000)
        assert result == 1


class TestStrncmp:
    def test_strncmp_equal_prefix(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["hello", "hello world"]
        result = string_funcs.strncmp(0x1000, 0x2000, 5)
        assert result == 0

    def test_strncmp_different(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["abc", "def"]
        result = string_funcs.strncmp(0x1000, 0x2000, 3)
        assert result == -1


class TestStrcasecmp:
    def test_strcasecmp_equal(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["Hello", "hello"]
        result = string_funcs.strcasecmp(0x1000, 0x2000)
        assert result == 0

    def test_strcasecmp_different(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["ABC", "xyz"]
        result = string_funcs.strcasecmp(0x1000, 0x2000)
        assert result == -1


class TestStrncasecmp:
    def test_strncasecmp_equal(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["Hello", "HELLO WORLD"]
        result = string_funcs.strncasecmp(0x1000, 0x2000, 5)
        assert result == 0


# ==================== strchr Tests ====================

class TestStrchr:
    def test_strchr_found(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = string_funcs.strchr(0x1000, ord('l'))
        assert result == 0x1000 + 2

    def test_strchr_not_found(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = string_funcs.strchr(0x1000, ord('x'))
        assert result == 0

    def test_strchr_null(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = string_funcs.strchr(0x1000, 0)
        assert result == 0x1000 + 5


class TestStrrchr:
    def test_strrchr_found(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = string_funcs.strrchr(0x1000, ord('l'))
        assert result == 0x1000 + 3  # Last 'l'

    def test_strrchr_not_found(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = string_funcs.strrchr(0x1000, ord('x'))
        assert result == 0


class TestStrchrnul:
    def test_strchrnul_found(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = string_funcs.strchrnul(0x1000, ord('e'))
        assert result == 0x1000 + 1

    def test_strchrnul_not_found(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = string_funcs.strchrnul(0x1000, ord('x'))
        assert result == 0x1000 + 5  # Returns end of string


# ==================== strstr Tests ====================

class TestStrstr:
    def test_strstr_found(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["hello world", "wor"]
        result = string_funcs.strstr(0x1000, 0x2000)
        assert result == 0x1000 + 6

    def test_strstr_not_found(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["hello world", "xyz"]
        result = string_funcs.strstr(0x1000, 0x2000)
        assert result == 0

    def test_strstr_empty_needle(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["hello", ""]
        result = string_funcs.strstr(0x1000, 0x2000)
        assert result == 0x1000


# ==================== Edge Cases ====================

class TestStringFunctionsEdgeCases:
    def test_stpncpy_short_src(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hi"
        result = string_funcs.stpncpy(0x2000, 0x1000, 10)
        assert result == 0x2000 + 2

    def test_strlcat_dest_at_size(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["hello", "world"]
        # size <= dest_len
        result = string_funcs.strlcat(0x2000, 0x1000, 5)
        assert result == 5 + 5

    def test_errno_message_lookup(self, mock_handler):
        from pyunidbg.android.libc.string import StringFunctions
        funcs = StringFunctions(mock_handler)
        
        # Check some common errno values
        assert funcs._errno_messages[0] == "Success"
        assert funcs._errno_messages[2] == "No such file or directory"
        assert funcs._errno_messages[13] == "Permission denied"
        assert funcs._errno_messages[22] == "Invalid argument"


# ==================== Span Functions Tests ====================

class TestStrspn:
    def test_strspn_all_accept(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["aab", "ab"]
        result = string_funcs.strspn(0x1000, 0x2000)
        assert result == 3

    def test_strspn_none_accept(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["xyz", "ab"]
        result = string_funcs.strspn(0x1000, 0x2000)
        assert result == 0

    def test_strspn_partial(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["aaxyz", "ab"]
        result = string_funcs.strspn(0x1000, 0x2000)
        assert result == 2


class TestStrcspn:
    def test_strcspn_none_reject(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["abc", "xyz"]
        result = string_funcs.strcspn(0x1000, 0x2000)
        assert result == 3

    def test_strcspn_immediate_reject(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["xabc", "xyz"]
        result = string_funcs.strcspn(0x1000, 0x2000)
        assert result == 0

    def test_strcspn_partial(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["abxyz", "xyz"]
        result = string_funcs.strcspn(0x1000, 0x2000)
        assert result == 2


class TestStrpbrk:
    def test_strpbrk_found(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["hello", "aeiou"]
        result = string_funcs.strpbrk(0x1000, 0x2000)
        assert result == 0x1000 + 1  # 'e' position

    def test_strpbrk_not_found(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["xyz", "aeiou"]
        result = string_funcs.strpbrk(0x1000, 0x2000)
        assert result == 0


# ==================== Strcasestr Tests ====================

class TestStrcasestr:
    def test_strcasestr_found(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["Hello World", "wor"]
        result = string_funcs.strcasestr(0x1000, 0x2000)
        assert result == 0x1000 + 6

    def test_strcasestr_not_found(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["hello", "xyz"]
        result = string_funcs.strcasestr(0x1000, 0x2000)
        assert result == 0

    def test_strcasestr_empty_needle(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["hello", ""]
        result = string_funcs.strcasestr(0x1000, 0x2000)
        assert result == 0x1000


class TestStrnstr:
    def test_strnstr_found(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["hello world", "wor"]
        result = string_funcs.strnstr(0x1000, 0x2000, 20)
        assert result == 0x1000 + 6

    def test_strnstr_not_found(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = ["hello", "xyz"]
        result = string_funcs.strnstr(0x1000, 0x2000, 20)
        assert result == 0


# ==================== Token Functions Tests ====================

class TestStrtok:
    def test_strtok_first_call(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = [",", "hello,world", ","]
        result = string_funcs.strtok(0x1000, 0x2000)
        # First token starts at beginning
        assert result == 0x1000


class TestStrtokR:
    def test_strtok_r_no_ptr(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.side_effect = [",", "hello,world"]
        result = string_funcs.strtok_r(0x1000, 0x2000, 0)
        assert result == 0x1000


class TestStrsep:
    def test_strsep_basic(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_ptr.return_value = 0x3000
        mock_handler._emulator.memory.read_string.side_effect = ["hello,world", ","]
        result = string_funcs.strsep(0x1000, 0x2000)
        assert result == 0x3000

    def test_strsep_null_ptr(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_ptr.return_value = 0
        result = string_funcs.strsep(0x1000, 0x2000)
        assert result == 0


# ==================== Allocation Functions Tests ====================

class TestStrdup:
    def test_strdup_basic(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        mock_handler.memory = MagicMock()
        mock_handler.memory.malloc.return_value = 0x5000
        string_funcs._handler = mock_handler
        
        result = string_funcs.strdup(0x1000)
        assert result == 0x5000

    def test_strdup_malloc_fails(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        mock_handler.memory = MagicMock()
        mock_handler.memory.malloc.return_value = 0
        string_funcs._handler = mock_handler
        
        result = string_funcs.strdup(0x1000)
        assert result == 0


class TestStrndup:
    def test_strndup_basic(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello world"
        mock_handler.memory = MagicMock()
        mock_handler.memory.malloc.return_value = 0x5000
        string_funcs._handler = mock_handler
        
        result = string_funcs.strndup(0x1000, 5)
        assert result == 0x5000


# ==================== Error Functions Tests ====================

class TestStrerror:
    def test_strerror_known_errno(self, string_funcs, mock_handler):
        mock_handler.memory = MagicMock()
        mock_handler.memory.malloc.return_value = 0x5000
        string_funcs._handler = mock_handler
        
        result = string_funcs.strerror(13)  # Permission denied
        assert result == 0x5000

    def test_strerror_unknown_errno(self, string_funcs, mock_handler):
        mock_handler.memory = MagicMock()
        mock_handler.memory.malloc.return_value = 0x5000
        string_funcs._handler = mock_handler
        
        result = string_funcs.strerror(999)
        assert result == 0x5000


class TestStrerrorR:
    def test_strerror_r_success(self, string_funcs, mock_handler):
        result = string_funcs.strerror_r(0, 0x2000, 100)
        assert result == 0  # Success

    def test_strerror_r_erange(self, string_funcs, mock_handler):
        result = string_funcs.strerror_r(0, 0x2000, 2)
        assert result == 34  # ERANGE


# ==================== Utility Functions Tests ====================

class TestStrrev:
    def test_strrev_basic(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = string_funcs.strrev(0x1000)
        assert result == 0x1000


class TestStrupr:
    def test_strupr_basic(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "hello"
        result = string_funcs.strupr(0x1000)
        assert result == 0x1000


class TestStrlwr:
    def test_strlwr_basic(self, string_funcs, mock_handler):
        mock_handler._emulator.memory.read_string.return_value = "HELLO"
        result = string_funcs.strlwr(0x1000)
        assert result == 0x1000
