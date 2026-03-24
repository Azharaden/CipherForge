# modes.py
# Mode operasi untuk CipherForge:
#   - CBC (Cipher Block Chaining): tiap blok XOR dulu sama blok sebelumnya
#   - CTR (Counter Mode): generate keystream pakai counter, XOR sama plaintext
#   - PKCS7 padding: tambahin byte supaya data jadi kelipatan 8

from .feistel import CipherForge, UKURAN_BLOK
from .utils   import bytes_acak, xor_bytes, pack32
import struct


# -------------------------------------------------------------------------
# PKCS7 Padding

# Masalah: cipher kerja per blok 8 byte.
# Kalau data cuma 5 byte, butuh tambahin 3 byte supaya jadi 8.
# PKCS7 bilang: tambahin N byte, tiap byte nilainya N.

# Contoh data "HELLO" (5 byte):
#   HELLO\x03\x03\x03  <- tambahin 3 byte bernilai 3

# Kalau data pas 8 byte, tetap tambahin 1 blok penuh (8 byte nilai 0x08)
# supaya waktu lepas padding tidak ambigu.
# -------------------------------------------------------------------------

def tambah_padding(data):
    sisa = UKURAN_BLOK - (len(data) % UKURAN_BLOK)
    return data + bytes([sisa] * sisa)


def lepas_padding(data):
    if not data:
        raise ValueError("Data kosong")

    nilai_padding = data[-1]

    if nilai_padding < 1 or nilai_padding > UKURAN_BLOK:
        raise ValueError(f"Padding tidak valid (nilai: {nilai_padding})")

    # Cek semua byte padding nilainya konsisten
    for b in data[-nilai_padding:]:
        if b != nilai_padding:
            raise ValueError("Padding rusak — kemungkinan kunci salah")

    return data[:-nilai_padding]


# =========================================================================
# MODE CBC — Cipher Block Chaining
#
# Cara kerja enkripsi:
#   Blok 1: enkripsi(plaintext_1 XOR IV)        -> ciphertext_1
#   Blok 2: enkripsi(plaintext_2 XOR ciphertext_1) -> ciphertext_2
#   Blok 3: enkripsi(plaintext_3 XOR ciphertext_2) -> ciphertext_3
#   ... dst
#
# Karena tiap blok "nyambung" ke blok sebelumnya, blok plaintext yang
# sama persis akan menghasilkan ciphertext berbeda. Ini keunggulan CBC
# dibanding ECB yang asal enkripsi saja.
#
# IV (Initialization Vector) = nilai awal acak 8 byte, dibuat baru
# setiap kali enkripsi, dan harus disimpan bersama ciphertext.
# =========================================================================

class ModeCBC:

    def __init__(self, cipher):
        self.cipher = cipher  # instance CipherForge

    def enkripsi(self, plaintext, iv=None):
        if iv is None:
            iv = bytes_acak(UKURAN_BLOK)

        data_padded  = tambah_padding(plaintext)
        ciphertext   = bytearray()
        blok_sebelum = iv  # mulai dari IV

        for i in range(0, len(data_padded), UKURAN_BLOK):
            blok = data_padded[i:i + UKURAN_BLOK]

            # XOR dulu sama blok ciphertext sebelumnya (CBC chaining)
            blok_xor = xor_bytes(blok, blok_sebelum)

            # Enkripsi blok yang sudah di-XOR
            blok_enc = self.cipher.enkripsi_blok(blok_xor)

            ciphertext.extend(blok_enc)
            blok_sebelum = blok_enc  # simpan untuk blok berikutnya

        return bytes(ciphertext), iv

    def dekripsi(self, ciphertext, iv):
        if len(ciphertext) % UKURAN_BLOK != 0:
            raise ValueError("Panjang ciphertext harus kelipatan 8 byte")

        plaintext    = bytearray()
        blok_sebelum = iv

        for i in range(0, len(ciphertext), UKURAN_BLOK):
            blok = ciphertext[i:i + UKURAN_BLOK]

            # Dekripsi blok dulu
            blok_dec = self.cipher.dekripsi_blok(blok)

            # XOR sama blok ciphertext sebelumnya (balik CBC chaining)
            blok_plain = xor_bytes(blok_dec, blok_sebelum)

            plaintext.extend(blok_plain)
            blok_sebelum = blok  # untuk blok berikutnya pakai ciphertext (bukan plaintext)

        return lepas_padding(bytes(plaintext))


# =========================================================================
# MODE CTR — Counter Mode
#
# Cara kerja:
#   1. Generate "keystream" dengan cara enkripsi (nonce + counter)
#   2. XOR keystream sama plaintext
#
#   counter_block = nonce (4 byte) + angka counter (4 byte)
#   keystream[0]  = enkripsi(nonce + 0)
#   keystream[1]  = enkripsi(nonce + 1)
#   keystream[2]  = enkripsi(nonce + 2)
#   ... dst
#
#   ciphertext = plaintext XOR keystream
#
# Keunggulan:
#   - Enkripsi = dekripsi (kode sama persis)
#   - Tidak perlu padding karena bisa handle panjang sembarang
#   - Tiap blok bisa diproses independen (bisa paralel)
#
# Nonce: angka acak 4 byte, harus beda tiap kali enkripsi
# =========================================================================

class ModeCTR:

    UKURAN_NONCE = 4  # byte

    def __init__(self, cipher):
        self.cipher = cipher

    def _buat_keystream_blok(self, nonce, counter):
        # Gabung nonce + counter jadi 8 byte, lalu enkripsi
        counter_bytes = struct.pack('>I', counter & 0xFFFFFFFF)
        blok_counter  = nonce[:self.UKURAN_NONCE] + counter_bytes
        return self.cipher.enkripsi_blok(blok_counter)

    def _proses(self, data, nonce):
        # Sama untuk enkripsi maupun dekripsi
        hasil   = bytearray()
        counter = 0

        for i in range(0, len(data), UKURAN_BLOK):
            blok      = data[i:i + UKURAN_BLOK]
            keystream = self._buat_keystream_blok(nonce, counter)

            # XOR data sama keystream (byte per byte)
            for j in range(len(blok)):
                hasil.append(blok[j] ^ keystream[j])

            counter += 1

        return bytes(hasil)

    def enkripsi(self, plaintext, nonce=None):
        if nonce is None:
            nonce = bytes_acak(self.UKURAN_NONCE)
        return self._proses(plaintext, nonce), nonce

    def dekripsi(self, ciphertext, nonce):
        # Persis sama dengan enkripsi!
        return self._proses(ciphertext, nonce)


# =========================================================================
# Helper: pilih mode berdasarkan nama string
# =========================================================================

def pilih_mode(nama_mode, kunci_master):
    cipher = CipherForge(kunci_master)
    nama   = nama_mode.strip().upper()

    if nama == 'CBC':
        return ModeCBC(cipher)
    elif nama == 'CTR':
        return ModeCTR(cipher)
    else:
        raise ValueError(f"Mode '{nama_mode}' tidak dikenal. Pilih CBC atau CTR")
