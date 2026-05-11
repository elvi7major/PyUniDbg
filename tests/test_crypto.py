"""
Tests for ARM Crypto Extensions Emulation module.
"""

import pytest
import hashlib
import struct

from pyunidbg.crypto import (
    CryptoAlgorithm, CryptoOperation,
    AESEngine, SHA256Engine, SHA1Engine, CRC32Engine, PMULLEngine,
    CryptoEmulator, CryptoContext, CryptoStatistics,
    create_crypto_emulator, AES, SHA256, SHA1, CRC32, PMULL
)


class TestAESEngine:
    """Tests for AES engine."""
    
    def test_create_engine(self):
        """Test creating AES engine."""
        engine = AESEngine()
        assert engine is not None
    
    def test_set_key_128(self):
        """Test setting 128-bit key."""
        engine = AESEngine()
        key = bytes(range(16))
        engine.set_key(key)
        
        assert engine.key_size == 16
        assert engine.rounds == 10
        assert len(engine.key_schedule) == 11
    
    def test_set_key_192(self):
        """Test setting 192-bit key."""
        engine = AESEngine()
        key = bytes(range(24))
        engine.set_key(key)
        
        assert engine.key_size == 24
        assert engine.rounds == 12
        assert len(engine.key_schedule) == 13
    
    def test_set_key_256(self):
        """Test setting 256-bit key."""
        engine = AESEngine()
        key = bytes(range(32))
        engine.set_key(key)
        
        assert engine.key_size == 32
        assert engine.rounds == 14
        assert len(engine.key_schedule) == 15
    
    def test_set_key_invalid(self):
        """Test setting invalid key size."""
        engine = AESEngine()
        with pytest.raises(ValueError):
            engine.set_key(bytes(15))  # Invalid size
    
    def test_sub_bytes(self):
        """Test S-box substitution."""
        engine = AESEngine()
        state = bytes([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                      0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        
        result = engine.sub_bytes(state)
        
        # Verify some known S-box outputs
        assert result[0] == 0x63  # S[0x00] = 0x63
        assert result[15] == 0x16  # S[0xFF] = 0x16
    
    def test_inv_sub_bytes(self):
        """Test inverse S-box substitution."""
        engine = AESEngine()
        state = bytes([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                      0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        
        substituted = engine.sub_bytes(state)
        recovered = engine.inv_sub_bytes(substituted)
        
        assert recovered == state
    
    def test_shift_rows(self):
        """Test shift rows."""
        engine = AESEngine()
        # 4x4 matrix in column-major order
        state = bytes([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])
        
        result = engine.shift_rows(state)
        
        # Row 0 unchanged
        assert result[0] == 0
        assert result[4] == 4
        # Row 1 shifted left by 1
        assert result[1] == 5
        # Row 2 shifted left by 2
        assert result[2] == 10
    
    def test_inv_shift_rows(self):
        """Test inverse shift rows."""
        engine = AESEngine()
        state = bytes(range(16))
        
        shifted = engine.shift_rows(state)
        recovered = engine.inv_shift_rows(shifted)
        
        assert recovered == state
    
    def test_mix_columns(self):
        """Test MixColumns."""
        engine = AESEngine()
        # Test vector from FIPS-197
        state = bytes([0xd4, 0xbf, 0x5d, 0x30,
                      0xe0, 0xb4, 0x52, 0xae,
                      0xb8, 0x41, 0x11, 0xf1,
                      0x1e, 0x27, 0x98, 0xe5])
        
        result = engine.mix_columns(state)
        
        # First column should transform correctly
        assert len(result) == 16
    
    def test_inv_mix_columns(self):
        """Test inverse MixColumns."""
        engine = AESEngine()
        state = bytes(range(16))
        
        mixed = engine.mix_columns(state)
        recovered = engine.inv_mix_columns(mixed)
        
        assert recovered == state
    
    def test_add_round_key(self):
        """Test AddRoundKey (XOR)."""
        engine = AESEngine()
        state = bytes([0xFF] * 16)
        key = bytes([0x55] * 16)
        
        result = engine.add_round_key(state, key)
        
        assert result == bytes([0xAA] * 16)
    
    def test_aese_instruction(self):
        """Test AESE instruction."""
        engine = AESEngine()
        state = bytes(16)
        round_key = bytes(16)
        
        result = engine.aese(state, round_key)
        
        assert len(result) == 16
    
    def test_aesd_instruction(self):
        """Test AESD instruction."""
        engine = AESEngine()
        state = bytes(16)
        round_key = bytes(16)
        
        result = engine.aesd(state, round_key)
        
        assert len(result) == 16
    
    def test_aesmc_instruction(self):
        """Test AESMC instruction."""
        engine = AESEngine()
        state = bytes(range(16))
        
        result = engine.aesmc(state)
        
        assert len(result) == 16
    
    def test_aesimc_instruction(self):
        """Test AESIMC instruction."""
        engine = AESEngine()
        state = bytes(range(16))
        
        result = engine.aesimc(state)
        
        assert len(result) == 16
    
    def test_encrypt_decrypt_block(self):
        """Test encrypting and decrypting a block."""
        engine = AESEngine()
        key = b'0123456789ABCDEF'  # 128-bit key
        plaintext = b'Hello, World!!!'  # 15 bytes + 1 padding = 16
        
        engine.set_key(key)
        
        # Pad to 16 bytes
        padded = plaintext + b'\x01'
        
        ciphertext = engine.encrypt_block(padded)
        decrypted = engine.decrypt_block(ciphertext)
        
        assert decrypted == padded
    
    def test_encrypt_block_size(self):
        """Test block size validation."""
        engine = AESEngine()
        engine.set_key(bytes(16))
        
        with pytest.raises(ValueError):
            engine.encrypt_block(bytes(15))  # Wrong size


class TestSHA256Engine:
    """Tests for SHA-256 engine."""
    
    def test_create_engine(self):
        """Test creating SHA-256 engine."""
        engine = SHA256Engine()
        assert engine is not None
    
    def test_reset(self):
        """Test reset."""
        engine = SHA256Engine()
        engine.update(b'test')
        engine.reset()
        
        assert engine.buffer == b''
        assert engine.length == 0
    
    def test_hash_empty(self):
        """Test hashing empty string."""
        engine = SHA256Engine()
        result = engine.hash(b'')
        
        # Known SHA-256 of empty string
        expected = hashlib.sha256(b'').digest()
        assert result == expected
    
    def test_hash_simple(self):
        """Test hashing simple string."""
        engine = SHA256Engine()
        result = engine.hash(b'abc')
        
        expected = hashlib.sha256(b'abc').digest()
        assert result == expected
    
    def test_hash_longer(self):
        """Test hashing longer string."""
        engine = SHA256Engine()
        data = b'The quick brown fox jumps over the lazy dog'
        result = engine.hash(data)
        
        expected = hashlib.sha256(data).digest()
        assert result == expected
    
    def test_hash_multi_block(self):
        """Test hashing multiple blocks."""
        engine = SHA256Engine()
        data = b'A' * 128  # Two 64-byte blocks
        result = engine.hash(data)
        
        expected = hashlib.sha256(data).digest()
        assert result == expected
    
    def test_incremental_update(self):
        """Test incremental updates."""
        engine = SHA256Engine()
        
        engine.update(b'hello')
        engine.update(b' ')
        engine.update(b'world')
        result = engine.digest()
        
        expected = hashlib.sha256(b'hello world').digest()
        assert result == expected
    
    def test_sha256su0(self):
        """Test SHA256SU0 instruction."""
        engine = SHA256Engine()
        w0 = bytes(16)
        w1 = bytes([1] * 16)
        
        result = engine.sha256su0(w0, w1)
        
        assert len(result) == 16
    
    def test_sha256su1(self):
        """Test SHA256SU1 instruction."""
        engine = SHA256Engine()
        w0 = bytes(16)
        w1 = bytes([1] * 16)
        w2 = bytes([2] * 16)
        
        result = engine.sha256su1(w0, w1, w2)
        
        assert len(result) == 16
    
    def test_sha256h(self):
        """Test SHA256H instruction."""
        engine = SHA256Engine()
        hash_state = bytes(16)
        w = bytes(16)
        k = bytes(16)
        
        result = engine.sha256h(hash_state, w, k)
        
        assert len(result) == 16
    
    def test_sha256h2(self):
        """Test SHA256H2 instruction."""
        engine = SHA256Engine()
        hash_state = bytes(16)
        w = bytes(16)
        k = bytes(16)
        
        result = engine.sha256h2(hash_state, w, k)
        
        assert len(result) == 16


class TestSHA1Engine:
    """Tests for SHA-1 engine."""
    
    def test_create_engine(self):
        """Test creating SHA-1 engine."""
        engine = SHA1Engine()
        assert engine is not None
    
    def test_sha1c(self):
        """Test SHA1C instruction."""
        engine = SHA1Engine()
        hash_abcd = bytes(16)
        hash_e = 0
        w = bytes(16)
        
        result = engine.sha1c(hash_abcd, hash_e, w)
        
        assert len(result) == 16
    
    def test_sha1p(self):
        """Test SHA1P instruction."""
        engine = SHA1Engine()
        hash_abcd = bytes(16)
        hash_e = 0
        w = bytes(16)
        
        result = engine.sha1p(hash_abcd, hash_e, w)
        
        assert len(result) == 16
    
    def test_sha1m(self):
        """Test SHA1M instruction."""
        engine = SHA1Engine()
        hash_abcd = bytes(16)
        hash_e = 0
        w = bytes(16)
        
        result = engine.sha1m(hash_abcd, hash_e, w)
        
        assert len(result) == 16
    
    def test_sha1h(self):
        """Test SHA1H instruction (rotate left by 30)."""
        engine = SHA1Engine()
        
        result = engine.sha1h(0x12345678)
        
        # Rotate left by 30 = rotate right by 2
        expected = ((0x12345678 << 30) | (0x12345678 >> 2)) & 0xFFFFFFFF
        assert result == expected
    
    def test_sha1su0(self):
        """Test SHA1SU0 instruction."""
        engine = SHA1Engine()
        w0 = bytes([1] * 16)
        w1 = bytes([2] * 16)
        w2 = bytes([3] * 16)
        
        result = engine.sha1su0(w0, w1, w2)
        
        assert len(result) == 16
    
    def test_sha1su1(self):
        """Test SHA1SU1 instruction."""
        engine = SHA1Engine()
        w0 = bytes(16)
        w1 = bytes([1] * 16)
        
        result = engine.sha1su1(w0, w1)
        
        assert len(result) == 16


class TestCRC32Engine:
    """Tests for CRC32 engine."""
    
    def test_create_engine(self):
        """Test creating CRC32 engine."""
        engine = CRC32Engine()
        assert engine is not None
    
    def test_create_castagnoli(self):
        """Test creating CRC32C engine."""
        engine = CRC32Engine(castagnoli=True)
        assert engine is not None
    
    def test_crc32b(self):
        """Test CRC32B instruction."""
        engine = CRC32Engine()
        
        crc = 0xFFFFFFFF
        result = engine.crc32b(crc, 0x41)  # 'A'
        
        assert result != crc  # Should change
    
    def test_crc32h(self):
        """Test CRC32H instruction."""
        engine = CRC32Engine()
        
        crc = 0xFFFFFFFF
        result = engine.crc32h(crc, 0x4142)  # 'AB'
        
        assert result != crc
    
    def test_crc32w(self):
        """Test CRC32W instruction."""
        engine = CRC32Engine()
        
        crc = 0xFFFFFFFF
        result = engine.crc32w(crc, 0x41424344)  # 'ABCD'
        
        assert result != crc
    
    def test_crc32x(self):
        """Test CRC32X instruction."""
        engine = CRC32Engine()
        
        crc = 0xFFFFFFFF
        result = engine.crc32x(crc, 0x4142434445464748)  # 'ABCDEFGH'
        
        assert result != crc
    
    def test_crc32_bytes(self):
        """Test CRC32 of byte sequence."""
        engine = CRC32Engine()
        
        result = engine.crc32(b'123456789')
        
        # Known CRC32 of "123456789"
        expected = 0xCBF43926
        assert result == expected
    
    def test_crc32c_bytes(self):
        """Test CRC32C of byte sequence."""
        engine = CRC32Engine(castagnoli=True)
        
        result = engine.crc32(b'123456789')
        
        # Known CRC32C of "123456789"
        expected = 0xE3069283
        assert result == expected
    
    def test_crc32_empty(self):
        """Test CRC32 of empty data."""
        engine = CRC32Engine()
        
        result = engine.crc32(b'')
        
        assert result == 0  # CRC of empty string is 0


class TestPMULLEngine:
    """Tests for polynomial multiply engine."""
    
    def test_create_engine(self):
        """Test creating PMULL engine."""
        engine = PMULLEngine()
        assert engine is not None
    
    def test_pmull_simple(self):
        """Test simple polynomial multiply."""
        engine = PMULLEngine()
        
        # Carry-less multiply: 3 * 5 in GF(2)
        # 3 = 0b11, 5 = 0b101
        # 0b11 * 0b101 = 0b1111 (XOR based)
        result = engine.pmull(0b11, 0b101, 8)
        
        # 11 * 101 = 11 + 1100 = 1111 (15)
        assert result == 0b1111
    
    def test_pmull_zero(self):
        """Test multiply by zero."""
        engine = PMULLEngine()
        
        result = engine.pmull(0x12345678, 0, 64)
        
        assert result == 0
    
    def test_pmull2(self):
        """Test PMULL2 (128-bit result)."""
        engine = PMULLEngine()
        
        high, low = engine.pmull2(0x12345678, 0x87654321)
        
        # Should produce 128-bit result
        assert isinstance(high, int)
        assert isinstance(low, int)


class TestCryptoEmulator:
    """Tests for main crypto emulator."""
    
    def test_create_emulator(self):
        """Test creating emulator."""
        emulator = CryptoEmulator()
        assert emulator is not None
    
    def test_enable_disable(self):
        """Test enable/disable."""
        emulator = CryptoEmulator()
        
        assert emulator.enabled
        
        emulator.disable()
        assert not emulator.enabled
        
        emulator.enable()
        assert emulator.enabled
    
    def test_aese_handler(self):
        """Test AESE instruction handler."""
        emulator = CryptoEmulator()
        state = bytes(16)
        round_key = bytes(16)
        
        result = emulator.handle_aese(state, round_key)
        
        assert len(result) == 16
        assert emulator.statistics.aes_operations == 1
    
    def test_aesd_handler(self):
        """Test AESD instruction handler."""
        emulator = CryptoEmulator()
        state = bytes(16)
        round_key = bytes(16)
        
        result = emulator.handle_aesd(state, round_key)
        
        assert len(result) == 16
    
    def test_aesmc_handler(self):
        """Test AESMC instruction handler."""
        emulator = CryptoEmulator()
        state = bytes(range(16))
        
        result = emulator.handle_aesmc(state)
        
        assert len(result) == 16
    
    def test_aesimc_handler(self):
        """Test AESIMC instruction handler."""
        emulator = CryptoEmulator()
        state = bytes(range(16))
        
        result = emulator.handle_aesimc(state)
        
        assert len(result) == 16
    
    def test_sha256h_handler(self):
        """Test SHA256H instruction handler."""
        emulator = CryptoEmulator()
        hash_state = bytes(16)
        w = bytes(16)
        k = bytes(16)
        
        result = emulator.handle_sha256h(hash_state, w, k)
        
        assert len(result) == 16
        assert emulator.statistics.sha_operations == 1
    
    def test_sha1c_handler(self):
        """Test SHA1C instruction handler."""
        emulator = CryptoEmulator()
        
        result = emulator.handle_sha1c(bytes(16), 0, bytes(16))
        
        assert len(result) == 16
    
    def test_crc32b_handler(self):
        """Test CRC32B instruction handler."""
        emulator = CryptoEmulator()
        
        result = emulator.handle_crc32b(0xFFFFFFFF, 0x41)
        
        assert isinstance(result, int)
        assert emulator.statistics.crc_operations == 1
    
    def test_crc32c_handler(self):
        """Test CRC32CB instruction handler."""
        emulator = CryptoEmulator()
        
        result = emulator.handle_crc32b(0xFFFFFFFF, 0x41, castagnoli=True)
        
        assert isinstance(result, int)
    
    def test_pmull_handler(self):
        """Test PMULL instruction handler."""
        emulator = CryptoEmulator()
        
        result = emulator.handle_pmull(0x12, 0x34)
        
        assert isinstance(result, int)
        assert emulator.statistics.pmull_operations == 1
    
    def test_pmull2_handler(self):
        """Test PMULL2 instruction handler."""
        emulator = CryptoEmulator()
        
        high, low = emulator.handle_pmull2(0x12345678, 0x87654321)
        
        assert isinstance(high, int)
        assert isinstance(low, int)
    
    def test_disabled_passthrough(self):
        """Test that disabled emulator passes through."""
        emulator = CryptoEmulator()
        emulator.disable()
        
        state = bytes(16)
        result = emulator.handle_aese(state, bytes(16))
        
        # When disabled, should return original state
        assert result == state
    
    def test_register_hook(self):
        """Test registering custom hook."""
        emulator = CryptoEmulator()
        
        hook_called = []
        def custom_aese(state, key):
            hook_called.append(True)
            return bytes([0x42] * 16)
        
        emulator.register_hook('aese', custom_aese)
        result = emulator.handle_aese(bytes(16), bytes(16))
        
        assert len(hook_called) == 1
        assert result == bytes([0x42] * 16)
    
    def test_unregister_hook(self):
        """Test unregistering hook."""
        emulator = CryptoEmulator()
        
        emulator.register_hook('aese', lambda s, k: bytes(16))
        emulator.unregister_hook('aese')
        
        assert 'aese' not in emulator._hooks
    
    def test_aes_encrypt_decrypt(self):
        """Test high-level AES encrypt/decrypt."""
        emulator = CryptoEmulator()
        key = b'0123456789ABCDEF'  # 128-bit
        plaintext = b'Hello, World!'
        
        ciphertext = emulator.aes_encrypt(plaintext, key)
        decrypted = emulator.aes_decrypt(ciphertext, key)
        
        assert decrypted == plaintext
    
    def test_sha256_hash(self):
        """Test high-level SHA-256 hash."""
        emulator = CryptoEmulator()
        data = b'test data'
        
        result = emulator.sha256_hash(data)
        expected = hashlib.sha256(data).digest()
        
        assert result == expected
    
    def test_crc32_checksum(self):
        """Test high-level CRC32 checksum."""
        emulator = CryptoEmulator()
        
        result = emulator.crc32_checksum(b'123456789')
        
        assert result == 0xCBF43926
    
    def test_crc32c_checksum(self):
        """Test high-level CRC32C checksum."""
        emulator = CryptoEmulator()
        
        result = emulator.crc32_checksum(b'123456789', castagnoli=True)
        
        assert result == 0xE3069283
    
    def test_get_statistics(self):
        """Test getting statistics."""
        emulator = CryptoEmulator()
        
        emulator.handle_aese(bytes(16), bytes(16))
        emulator.handle_sha256h(bytes(16), bytes(16), bytes(16))
        
        stats = emulator.get_statistics()
        
        assert stats['aes_operations'] == 1
        assert stats['sha_operations'] == 1
    
    def test_reset_statistics(self):
        """Test resetting statistics."""
        emulator = CryptoEmulator()
        
        emulator.handle_aese(bytes(16), bytes(16))
        emulator.reset_statistics()
        
        stats = emulator.get_statistics()
        assert stats['aes_operations'] == 0
    
    def test_set_intercept_mode(self):
        """Test setting intercept mode."""
        emulator = CryptoEmulator()
        
        emulator.set_intercept_mode(True)
        assert emulator._intercept_mode
        
        emulator.set_intercept_mode(False)
        assert not emulator._intercept_mode


class TestConvenienceFunctions:
    """Tests for convenience functions and aliases."""
    
    def test_create_crypto_emulator(self):
        """Test create_crypto_emulator function."""
        emulator = create_crypto_emulator()
        assert isinstance(emulator, CryptoEmulator)
    
    def test_aes_alias(self):
        """Test AES alias."""
        assert AES is AESEngine
    
    def test_sha256_alias(self):
        """Test SHA256 alias."""
        assert SHA256 is SHA256Engine
    
    def test_sha1_alias(self):
        """Test SHA1 alias."""
        assert SHA1 is SHA1Engine
    
    def test_crc32_alias(self):
        """Test CRC32 alias."""
        assert CRC32 is CRC32Engine
    
    def test_pmull_alias(self):
        """Test PMULL alias."""
        assert PMULL is PMULLEngine


class TestCryptoAlgorithmEnum:
    """Tests for CryptoAlgorithm enum."""
    
    def test_aes(self):
        """Test AES algorithm enum."""
        assert CryptoAlgorithm.AES is not None
    
    def test_sha1(self):
        """Test SHA1 algorithm enum."""
        assert CryptoAlgorithm.SHA1 is not None
    
    def test_sha256(self):
        """Test SHA256 algorithm enum."""
        assert CryptoAlgorithm.SHA256 is not None
    
    def test_crc32(self):
        """Test CRC32 algorithm enum."""
        assert CryptoAlgorithm.CRC32 is not None


class TestCryptoContext:
    """Tests for CryptoContext dataclass."""
    
    def test_create_context(self):
        """Test creating crypto context."""
        ctx = CryptoContext(algorithm=CryptoAlgorithm.AES)
        
        assert ctx.algorithm == CryptoAlgorithm.AES
        assert ctx.key == b''
        assert ctx.mode == 'ECB'
    
    def test_context_with_key(self):
        """Test context with key."""
        ctx = CryptoContext(
            algorithm=CryptoAlgorithm.AES,
            key=b'0123456789ABCDEF',
            iv=b'FEDCBA9876543210',
            mode='CBC'
        )
        
        assert len(ctx.key) == 16
        assert len(ctx.iv) == 16
        assert ctx.mode == 'CBC'


class TestAESVectors:
    """Test vectors for AES."""
    
    def test_aes_known_vector(self):
        """Test with known test vector."""
        engine = AESEngine()
        
        # FIPS-197 test vector
        key = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
        plaintext = bytes.fromhex('00112233445566778899aabbccddeeff')
        expected = bytes.fromhex('69c4e0d86a7b0430d8cdb78070b4c55a')
        
        engine.set_key(key)
        ciphertext = engine.encrypt_block(plaintext)
        
        assert ciphertext == expected
    
    def test_aes_decrypt_vector(self):
        """Test decryption with known vector."""
        engine = AESEngine()
        
        key = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
        ciphertext = bytes.fromhex('69c4e0d86a7b0430d8cdb78070b4c55a')
        expected = bytes.fromhex('00112233445566778899aabbccddeeff')
        
        engine.set_key(key)
        plaintext = engine.decrypt_block(ciphertext)
        
        assert plaintext == expected


class TestSHA256Vectors:
    """Test vectors for SHA-256."""
    
    def test_sha256_empty(self):
        """Test SHA-256 of empty string."""
        engine = SHA256Engine()
        result = engine.hash(b'')
        
        expected = bytes.fromhex(
            'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
        )
        assert result == expected
    
    def test_sha256_abc(self):
        """Test SHA-256 of 'abc'."""
        engine = SHA256Engine()
        result = engine.hash(b'abc')
        
        expected = bytes.fromhex(
            'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
        )
        assert result == expected


class TestIntegration:
    """Integration tests."""
    
    def test_full_aes_workflow(self):
        """Test complete AES workflow."""
        emulator = create_crypto_emulator()
        
        # Use 256-bit key
        key = bytes(range(32))
        message = b'This is a secret message that needs to be encrypted!'
        
        # Encrypt
        ciphertext = emulator.aes_encrypt(message, key)
        
        # Decrypt
        plaintext = emulator.aes_decrypt(ciphertext, key)
        
        assert plaintext == message
    
    def test_full_hash_workflow(self):
        """Test complete hash workflow."""
        emulator = create_crypto_emulator()
        
        data = b'Data to be hashed for integrity verification'
        
        # Hash with our implementation
        our_hash = emulator.sha256_hash(data)
        
        # Hash with hashlib
        expected_hash = hashlib.sha256(data).digest()
        
        assert our_hash == expected_hash
    
    def test_crc_workflow(self):
        """Test complete CRC workflow."""
        emulator = create_crypto_emulator()
        
        data = b'Check this data integrity'
        
        crc = emulator.crc32_checksum(data)
        crc_c = emulator.crc32_checksum(data, castagnoli=True)
        
        # CRC and CRC-C should be different
        assert crc != crc_c
    
    def test_statistics_tracking(self):
        """Test statistics tracking across operations."""
        emulator = create_crypto_emulator()
        
        # Perform operations that use instruction handlers
        emulator.handle_aese(bytes(16), bytes(16))
        emulator.handle_sha256h(bytes(16), bytes(16), bytes(16))
        emulator.handle_crc32b(0xFFFFFFFF, 0x41)
        
        stats = emulator.get_statistics()
        
        assert stats['aes_operations'] > 0
        assert stats['sha_operations'] > 0
        assert stats['crc_operations'] > 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
