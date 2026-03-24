
# Cara kerja singkat:
#   - Blok 8 byte dipecah jadi dua: L (kiri) dan R (kanan), masing-masing 32-bit
#   - Diproses 16 putaran (ronde)
#   - Tiap ronde: L_baru = R_lama, R_baru = L_lama XOR F(R_lama, kunci_ronde)
#   - Dekripsi sama persis, cuma urutan kunci dibalik

from .utils import (
    rotate_left_32, rotate_right_32,
    xor_bytes, pack32, unpack32,
    pecah_blok, gabung_blok
)

UKURAN_BLOK = 8   # byte
UKURAN_KUNCI = 16  # byte (128-bit)
JUMLAH_RONDE = 16

# -------------------------------------------------------------------------
# S-Box: tabel substitusi 256 nilai
# Tiap byte diubah ke byte lain supaya hubungan input-output jadi tidak linier.
# Ini bikin cipher susah dianalisis secara statistik.
# (tabel ini deterministik, sama persis setiap kali program jalan)
# -------------------------------------------------------------------------

SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]

# Invers S-Box: untuk dekripsi
# Dihitung otomatis: kalau SBOX[3] = 7, maka SBOX_INV[7] = 3
SBOX_INV = [0] * 256
for _i, _v in enumerate(SBOX):
    SBOX_INV[_v] = _i


# -------------------------------------------------------------------------
# P-Box: pola urutan bit baru untuk 32 posisi
# Bit ke-0 pindah ke posisi 0, bit ke-1 ke posisi 4, dst.
# Tujuannya: satu bit yang berubah di input akan mempengaruhi
# banyak bit di output (efek difusi)
# -------------------------------------------------------------------------

PBOX = [
     0,  4,  8, 12, 16, 20, 24, 28,
     1,  5,  9, 13, 17, 21, 25, 29,
     2,  6, 10, 14, 18, 22, 26, 30,
     3,  7, 11, 15, 19, 23, 27, 31,
]

PBOX_INV = [0] * 32
for _i, _v in enumerate(PBOX):
    PBOX_INV[_v] = _i


# Konstanta ronde (diambil dari digit pi, supaya tidak ada pola tersembunyi)
KONSTANTA_RONDE = [
    0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344,
    0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89,
    0x452821E6, 0x38D01377, 0xBE5466CF, 0x34E90C6C,
    0xC0AC29B7, 0xC97C50DD, 0x3F84D5B5, 0xB5470917,
]


# =========================================================================
# FUNGSI KRIPTOGRAFI 1: XOR
# Paling sederhana - campur data dengan kunci pakai XOR
# Sifat: A XOR K XOR K = A  (bisa balik ke semula dengan kunci yang sama)
# =========================================================================

def f_xor(nilai, kunci):
    return (nilai ^ kunci) & 0xFFFFFFFF


# =========================================================================
# FUNGSI KRIPTOGRAFI 2: S-Box Substitution
# Ganti tiap byte menggunakan tabel SBOX di atas.
# Bikin cipher jadi tidak linier = lebih susah dibobol
# =========================================================================

def f_sbox(nilai):
    b0 = SBOX[(nilai >> 24) & 0xFF]  # byte paling kiri
    b1 = SBOX[(nilai >> 16) & 0xFF]
    b2 = SBOX[(nilai >>  8) & 0xFF]
    b3 = SBOX[ nilai        & 0xFF]  # byte paling kanan
    return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3


def f_sbox_balik(nilai):
    b0 = SBOX_INV[(nilai >> 24) & 0xFF]
    b1 = SBOX_INV[(nilai >> 16) & 0xFF]
    b2 = SBOX_INV[(nilai >>  8) & 0xFF]
    b3 = SBOX_INV[ nilai        & 0xFF]
    return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3


# =========================================================================
# FUNGSI KRIPTOGRAFI 3: P-Box Permutation
# Pindah-pindahkan posisi bit sesuai tabel PBOX.
# Kalau satu bit berubah, banyak bit lain ikut terpengaruh.
# =========================================================================

def f_pbox(nilai):
    hasil = 0
    for i in range(32):
        bit = (nilai >> (31 - i)) & 1
        hasil |= bit << (31 - PBOX[i])
    return hasil & 0xFFFFFFFF


def f_pbox_balik(nilai):
    hasil = 0
    for i in range(32):
        bit = (nilai >> (31 - i)) & 1
        hasil |= bit << (31 - PBOX_INV[i])
    return hasil & 0xFFFFFFFF


# =========================================================================
# FUNGSI KRIPTOGRAFI 4: Bit Rotation
# Putar bit ke kiri secara circular (bit yang keluar kiri masuk lagi kanan)
# Jumlah putaran berbeda tiap ronde supaya makin susah diprediksi
# =========================================================================

def f_rotate(nilai, jumlah_putaran):
    return rotate_left_32(nilai, jumlah_putaran)


def f_rotate_balik(nilai, jumlah_putaran):
    return rotate_right_32(nilai, jumlah_putaran)


# =========================================================================
# KEY SCHEDULE: buat 16 kunci ronde dari 1 kunci master
# Setiap ronde punya kunci berbeda supaya makin aman
# =========================================================================

def buat_kunci_ronde(kunci_master):
    # Pastikan kunci tepat 16 byte
    k = bytearray(UKURAN_KUNCI)
    for i in range(UKURAN_KUNCI):
        k[i] = kunci_master[i % len(kunci_master)]

    # Pecah jadi 4 word 32-bit
    W = [unpack32(bytes(k[i*4:(i+1)*4])) for i in range(4)]

    kunci_ronde = []
    for r in range(JUMLAH_RONDE):
        idx = r % 4
        w = W[idx]

        # Transformasi: putar -> substitusi -> XOR konstanta
        w = rotate_left_32(w, (r % 8) + 1)
        w = f_sbox(w)
        w ^= KONSTANTA_RONDE[r]

        # Update word (key expansion)
        W[idx] = (W[idx] ^ W[(idx + 1) % 4] ^ w) & 0xFFFFFFFF
        kunci_ronde.append(W[idx])

    return kunci_ronde


# =========================================================================
# FUNGSI RONDE F
# Ini jantungnya Feistel: semua 4 fungsi kriptografi digabung di sini
# F(setengah_blok, kunci) = PBox( SBox( Rotate( XOR(setengah_blok, kunci) ) ) )
# =========================================================================

def fungsi_ronde(setengah, kunci, nomor_ronde):
    jumlah_putar = (nomor_ronde % 7) + 3  # antara 3-9, beda tiap ronde

    hasil = f_xor(setengah, kunci)       # 1. Campur dengan kunci
    hasil = f_rotate(hasil, jumlah_putar) # 2. Putar bit
    hasil = f_sbox(hasil)                # 3. Substitusi non-linear
    hasil = f_pbox(hasil)                # 4. Permutasi posisi bit
    return hasil


# =========================================================================
# FEISTEL CIPHER - class utama
# =========================================================================

class CipherForge:

    def __init__(self, kunci_master):
        if not kunci_master:
            raise ValueError("Kunci tidak boleh kosong")
        self.kunci_ronde = buat_kunci_ronde(kunci_master)

    def enkripsi_blok(self, blok):
        if len(blok) != UKURAN_BLOK:
            raise ValueError(f"Blok harus {UKURAN_BLOK} byte")

        L, R = pecah_blok(blok)

        # 16 ronde Feistel
        # Setiap ronde: L baru = R lama, R baru = L lama XOR F(R lama)
        for r in range(JUMLAH_RONDE):
            F_hasil = fungsi_ronde(R, self.kunci_ronde[r], r)
            L_baru  = R
            R_baru  = (L ^ F_hasil) & 0xFFFFFFFF
            L, R    = L_baru, R_baru

        # Swap terakhir (standar Feistel supaya dekripsi bisa pakai struktur sama)
        return gabung_blok(R, L)

    def dekripsi_blok(self, blok):
        if len(blok) != UKURAN_BLOK:
            raise ValueError(f"Blok harus {UKURAN_BLOK} byte")

        # Balik swap terakhir enkripsi
        R, L = pecah_blok(blok)

        # Dekripsi = enkripsi dengan urutan kunci terbalik (ronde 15 -> 0)
        for r in range(JUMLAH_RONDE - 1, -1, -1):
            F_hasil = fungsi_ronde(L, self.kunci_ronde[r], r)
            R_baru  = L
            L_baru  = (R ^ F_hasil) & 0xFFFFFFFF
            L, R    = L_baru, R_baru

        return gabung_blok(L, R)
