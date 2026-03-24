import os
import struct


# -------------------------------------------------------------------------
# Konversi bytes <-> list bit
# Misal: bytes([0b10110000]) -> [1, 0, 1, 1, 0, 0, 0, 0]
# -------------------------------------------------------------------------

def bytes_to_bits(data):
    bits = []
    for byte in data:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits


def bits_to_bytes(bits):
    if len(bits) % 8 != 0:
        raise ValueError("Jumlah bit harus kelipatan 8")
    result = []
    for i in range(0, len(bits), 8):
        nilai = 0
        for j in range(8):
            nilai = (nilai << 1) | bits[i + j]
        result.append(nilai)
    return bytes(result)


# -------------------------------------------------------------------------
# XOR dua bytes yang panjangnya sama
# Contoh: xor_bytes(b'\xAB', b'\x0F') -> b'\xA4'
# -------------------------------------------------------------------------

def xor_bytes(a, b):
    if len(a) != len(b):
        raise ValueError(f"Panjang harus sama: {len(a)} vs {len(b)}")
    return bytes(x ^ y for x, y in zip(a, b))


# -------------------------------------------------------------------------
# Rotasi bit circular (tidak ada bit yang hilang, hanya berputar)
# rotate_left_32(0b10000001, 1) -> 0b00000011
# -------------------------------------------------------------------------

def rotate_left_32(nilai, shift):
    shift = shift % 32
    return ((nilai << shift) | (nilai >> (32 - shift))) & 0xFFFFFFFF


def rotate_right_32(nilai, shift):
    shift = shift % 32
    return ((nilai >> shift) | (nilai << (32 - shift))) & 0xFFFFFFFF


# -------------------------------------------------------------------------
# Pack/unpack integer 32-bit ke/dari 4 bytes (big-endian)
# -------------------------------------------------------------------------

def pack32(n):
    return struct.pack('>I', n & 0xFFFFFFFF)


def unpack32(data):
    return struct.unpack('>I', data[:4])[0]


# -------------------------------------------------------------------------
# Pisah blok 8 byte menjadi dua bagian 32-bit (L dan R)
# dan gabungkan kembali
# -------------------------------------------------------------------------

def pecah_blok(blok):
    L = unpack32(blok[:4])
    R = unpack32(blok[4:])
    return L, R


def gabung_blok(L, R):
    return pack32(L) + pack32(R)


# -------------------------------------------------------------------------
# Generate bytes acak (untuk IV dan nonce)
# -------------------------------------------------------------------------

def bytes_acak(n):
    return os.urandom(n)


def buat_kunci(panjang_bit=128):
    return os.urandom(panjang_bit // 8)


# -------------------------------------------------------------------------
# Konversi hex <-> bytes
# -------------------------------------------------------------------------

def ke_hex(data):
    return data.hex()


def dari_hex(hex_str):
    hex_str = hex_str.strip().replace(' ', '')
    return bytes.fromhex(hex_str)
