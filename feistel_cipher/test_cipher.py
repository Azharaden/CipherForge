# test_cipher.py
# Uji coba semua bagian CipherForge satu per satu.
# Jalankan: python test_cipher.py
#
# Kalau semua PASS berarti cipher bekerja dengan benar.

import sys
import os
import random

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from crypto.feistel import (
    CipherForge, buat_kunci_ronde,
    f_xor, f_sbox, f_sbox_balik,
    f_pbox, f_pbox_balik, f_rotate, f_rotate_balik,
    SBOX, SBOX_INV, PBOX, PBOX_INV,
    UKURAN_BLOK, JUMLAH_RONDE
)
from crypto.modes import (
    ModeCBC, ModeCTR, pilih_mode,
    tambah_padding, lepas_padding
)
from crypto.utils import (
    xor_bytes, ke_hex, dari_hex, bytes_acak,
    rotate_left_32, rotate_right_32,
    pecah_blok, gabung_blok, pack32, unpack32,
    bytes_to_bits, bits_to_bytes
)

HIJAU  = '\033[92m'
MERAH  = '\033[91m'
KUNING = '\033[93m'
RESET  = '\033[0m'
TEBAL  = '\033[1m'

lulus = 0
gagal = 0


def ok(nama):
    global lulus
    lulus += 1
    print(f"  {HIJAU}PASS{RESET}  {nama}")


def fail(nama, detail=''):
    global gagal
    gagal += 1
    print(f"  {MERAH}FAIL{RESET}  {nama}")
    if detail:
        print(f"        {MERAH}> {detail}{RESET}")


def bagian(judul):
    print(f"\n{TEBAL}{'─'*55}{RESET}")
    print(f"{TEBAL}  {judul}{RESET}")
    print(f"{TEBAL}{'─'*55}{RESET}")


# =================================================================
# 1. Utils
# =================================================================
def test_utils():
    bagian("1. Utils")

    # Rotasi kiri dan kanan harus saling invers
    try:
        for nilai in [0x12345678, 0xDEADBEEF, 0x00000001, 0xFFFFFFFF]:
            for shift in [1, 3, 7, 16, 31]:
                diputar = rotate_left_32(nilai, shift)
                kembali = rotate_right_32(diputar, shift)
                assert kembali == nilai
        ok("Rotasi kiri/kanan saling invers (berbagai nilai & shift)")
    except AssertionError as e:
        fail("Rotasi kiri/kanan", str(e))

    # XOR harus self-invers: a XOR k XOR k = a
    try:
        a = bytes([0xFF, 0x00, 0xAB, 0x12, 0x34, 0x56, 0x78, 0x9A])
        k = bytes([0x0F, 0xF0, 0x55, 0xAA, 0x11, 0x22, 0x33, 0x44])
        hasil = xor_bytes(a, k)
        assert xor_bytes(hasil, k) == a  # XOR dua kali = kembali ke asal
        ok("XOR self-invers: a XOR k XOR k = a")
    except AssertionError as e:
        fail("XOR self-invers", str(e))

    # Pecah dan gabung blok harus kembali ke semula
    try:
        for _ in range(20):
            data = bytes_acak(UKURAN_BLOK)
            L, R = pecah_blok(data)
            assert gabung_blok(L, R) == data
        ok("Pecah blok -> gabung blok -> kembali ke data asli (20x)")
    except AssertionError as e:
        fail("Pecah/gabung blok", str(e))

    # Konversi hex bolak-balik
    try:
        data = bytes_acak(32)
        assert dari_hex(ke_hex(data)) == data
        ok("Konversi hex bolak-balik")
    except AssertionError as e:
        fail("Konversi hex", str(e))

    # Konversi bits bolak-balik
    try:
        data = bytes_acak(16)
        assert bits_to_bytes(bytes_to_bits(data)) == data
        ok("Konversi bytes->bits->bytes kembali ke semula")
    except AssertionError as e:
        fail("Konversi bits", str(e))


# =================================================================
# 2. Fungsi Kriptografi
# =================================================================
def test_fungsi_kripto():
    bagian("2. Fungsi Kriptografi Dasar")

    # Fungsi 1: XOR
    try:
        for nilai in [0x12345678, 0xDEADBEEF, 0, 0xFFFFFFFF]:
            for kunci in [0xABCDEF01, 0, 0xFFFFFFFF]:
                terenkripsi = f_xor(nilai, kunci)
                terdekripsi = f_xor(terenkripsi, kunci)  # XOR lagi = kembali
                assert terdekripsi == nilai
        ok("[Fungsi 1] XOR bolak-balik dengan kunci yang sama")
    except AssertionError as e:
        fail("[Fungsi 1] XOR", str(e))

    # Fungsi 2: S-Box harus punya tepat 256 entri dan invers yang benar
    try:
        assert len(SBOX) == 256 and len(SBOX_INV) == 256
        for i in range(256):
            assert SBOX_INV[SBOX[i]] == i
        ok("[Fungsi 2] S-Box 256 entri, invers valid untuk semua nilai")
    except AssertionError as e:
        fail("[Fungsi 2] S-Box invers", str(e))

    try:
        for _ in range(100):
            nilai = random.randint(0, 0xFFFFFFFF)
            assert f_sbox_balik(f_sbox(nilai)) == nilai
        ok("[Fungsi 2] S-Box bolak-balik (100 nilai acak)")
    except AssertionError as e:
        fail("[Fungsi 2] S-Box bolak-balik", str(e))

    # Cek non-linearitas: output S-Box harus berbeda dari input
    try:
        beda = sum(1 for i in range(256) if SBOX[i] != i)
        assert beda >= 240
        ok(f"[Fungsi 2] S-Box non-linear: {beda}/256 nilai berubah")
    except AssertionError as e:
        fail("[Fungsi 2] S-Box non-linear", str(e))

    # Fungsi 3: P-Box harus permutasi valid (bijection)
    try:
        assert sorted(PBOX) == list(range(32))  # semua posisi 0-31 ada
        ok("[Fungsi 3] P-Box adalah permutasi valid (semua posisi 0-31 ada)")
    except AssertionError as e:
        fail("[Fungsi 3] P-Box valid", str(e))

    try:
        for _ in range(100):
            nilai = random.randint(0, 0xFFFFFFFF)
            assert f_pbox_balik(f_pbox(nilai)) == nilai
        ok("[Fungsi 3] P-Box bolak-balik (100 nilai acak)")
    except AssertionError as e:
        fail("[Fungsi 3] P-Box bolak-balik", str(e))

    # Fungsi 4: Rotasi
    try:
        for _ in range(100):
            nilai = random.randint(0, 0xFFFFFFFF)
            shift = random.randint(1, 31)
            assert f_rotate_balik(f_rotate(nilai, shift), shift) == nilai
        ok("[Fungsi 4] Rotasi kiri lalu kanan kembali ke semula (100x)")
    except AssertionError as e:
        fail("[Fungsi 4] Rotasi", str(e))


# =================================================================
# 3. Key Schedule
# =================================================================
def test_key_schedule():
    bagian("3. Key Schedule (Penjadwalan Kunci)")

    try:
        kunci = b'IniKunciMaster16'
        ronde_keys = buat_kunci_ronde(kunci)
        assert len(ronde_keys) == JUMLAH_RONDE
        ok(f"Key schedule menghasilkan tepat {JUMLAH_RONDE} kunci ronde")
    except AssertionError as e:
        fail("Jumlah kunci ronde", str(e))

    try:
        ronde_keys = buat_kunci_ronde(b'KunciTest123456!')
        jumlah_unik = len(set(ronde_keys))
        assert jumlah_unik >= JUMLAH_RONDE * 0.75
        ok(f"Key schedule: {jumlah_unik}/{JUMLAH_RONDE} kunci ronde unik")
    except AssertionError as e:
        fail("Kunci ronde harus unik", str(e))

    try:
        rk1 = buat_kunci_ronde(b'KunciAAAAAAAA123')
        rk2 = buat_kunci_ronde(b'KunciBBBBBBBB456')
        beda = sum(1 for a, b in zip(rk1, rk2) if a != b)
        assert beda >= JUMLAH_RONDE * 0.8
        ok(f"Kunci berbeda -> {beda}/{JUMLAH_RONDE} kunci ronde berbeda")
    except AssertionError as e:
        fail("Kunci berbeda -> kunci ronde berbeda", str(e))

    try:
        rk = buat_kunci_ronde(b'pendek')  # kunci pendek dari 16 byte
        assert len(rk) == JUMLAH_RONDE
        ok("Kunci pendek (< 16 byte) tetap bisa diproses")
    except Exception as e:
        fail("Kunci pendek", str(e))


# =================================================================
# 4. Feistel Block Cipher
# =================================================================
def test_feistel():
    bagian("4. Feistel Block Cipher")

    try:
        cipher = CipherForge(b'KunciTest12345!!')
        blok   = bytes([0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF])
        ct     = cipher.enkripsi_blok(blok)
        pt     = cipher.dekripsi_blok(ct)
        assert pt == blok
        ok("Enkripsi -> dekripsi blok kembali ke semula (blok tetap)")
    except Exception as e:
        fail("Enkripsi/dekripsi blok tetap", str(e))

    try:
        cipher = CipherForge(b'KunciTest98765!!')
        for _ in range(100):
            blok = bytes_acak(UKURAN_BLOK)
            assert cipher.dekripsi_blok(cipher.enkripsi_blok(blok)) == blok
        ok("Enkripsi -> dekripsi blok kembali ke semula (100 blok acak)")
    except Exception as e:
        fail("Enkripsi/dekripsi blok acak 100x", str(e))

    try:
        c1 = CipherForge(b'KunciAAAAAAAAAAAA')
        c2 = CipherForge(b'KunciBBBBBBBBBBBB')
        blok = bytes([0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE])
        assert c1.enkripsi_blok(blok) != c2.enkripsi_blok(blok)
        ok("Kunci berbeda menghasilkan ciphertext berbeda")
    except AssertionError as e:
        fail("Kunci berbeda -> ciphertext berbeda", str(e))

    try:
        # Ubah 1 bit di plaintext -> banyak bit di ciphertext yang berubah
        cipher  = CipherForge(b'AvalancheTestKey')
        blok    = bytes(8)  # semua nol
        diubah  = bytearray(blok); diubah[0] ^= 0x01; diubah = bytes(diubah)
        ct1     = cipher.enkripsi_blok(blok)
        ct2     = cipher.enkripsi_blok(diubah)
        bit_beda = bin(int.from_bytes(xor_bytes(ct1, ct2), 'big')).count('1')
        assert bit_beda >= 20
        ok(f"Avalanche effect: 1-bit berubah -> {bit_beda}/64 bit ciphertext berubah")
    except AssertionError as e:
        fail("Avalanche effect", str(e))

    try:
        # Cipher tidak boleh menghasilkan output sama dengan input (bukan identity)
        cipher = CipherForge(b'NotIdentityCheckK')
        for _ in range(20):
            blok = bytes_acak(UKURAN_BLOK)
            assert cipher.enkripsi_blok(blok) != blok
        ok("Enkripsi selalu mengubah data (bukan identity function)")
    except AssertionError:
        fail("Cipher bukan identity", "Ada blok yang tidak berubah setelah enkripsi")


# =================================================================
# 5. PKCS7 Padding
# =================================================================
def test_padding():
    bagian("5. PKCS7 Padding")

    kasus = [
        (b'',           bytes([8]*8)),          # kosong -> 1 blok padding penuh
        (b'A',          b'A' + bytes([7]*7)),   # 1 byte -> tambahin 7
        (b'ABCDEFGH',   b'ABCDEFGH' + bytes([8]*8)),  # pas 8 byte -> tambahin blok
        (b'ABCDEFGHI',  b'ABCDEFGHI' + bytes([7]*7)), # 9 byte -> tambahin 7
    ]

    try:
        for data, hasil_harap in kasus:
            assert tambah_padding(data) == hasil_harap
        ok("Padding menghasilkan byte yang benar untuk 4 kasus")
    except AssertionError as e:
        fail("Nilai padding", str(e))

    try:
        for data, _ in kasus:
            padded = tambah_padding(data)
            assert lepas_padding(padded) == data
            assert len(padded) % UKURAN_BLOK == 0
        ok("Tambah padding -> lepas padding = kembali ke data asal")
    except AssertionError as e:
        fail("Padding bolak-balik", str(e))

    try:
        # Padding tidak valid harus raise ValueError
        lepas_padding(bytes([0]*7 + [9]))  # nilai 9 > ukuran blok 8
        fail("Deteksi padding tidak valid", "Harusnya raise ValueError")
    except ValueError:
        ok("Padding tidak valid -> ValueError (nilai melebihi ukuran blok)")

    try:
        for n in range(1, 33):
            data   = bytes(range(n % 256)) * (n // 256 + 1)
            data   = data[:n]
            padded = tambah_padding(data)
            assert len(padded) % UKURAN_BLOK == 0
            assert lepas_padding(padded) == data
        ok("Padding benar untuk berbagai panjang data (1 sampai 32 byte)")
    except AssertionError as e:
        fail("Padding berbagai panjang", str(e))


# =================================================================
# 6. Mode CBC
# =================================================================
def test_cbc():
    bagian("6. Mode CBC (Cipher Block Chaining)")

    kunci  = b'KunciCBCTest1234'
    cipher = CipherForge(kunci)
    cbc    = ModeCBC(cipher)

    try:
        for pesan in [b'Halo', b'A'*8, b'Test CBC mode!', b'\x00'*100, bytes_acak(256)]:
            ct, iv = cbc.enkripsi(pesan)
            pt     = cbc.dekripsi(ct, iv)
            assert pt == pesan
        ok("CBC enkripsi/dekripsi 5 pesan berbeda berhasil")
    except Exception as e:
        fail("CBC bolak-balik", str(e))

    try:
        pesan = b'Pesan yang sama persis'
        ct1, iv1 = cbc.enkripsi(pesan)
        ct2, iv2 = cbc.enkripsi(pesan)
        # IV harus berbeda setiap enkripsi -> ciphertext pun berbeda
        assert iv1 != iv2
        assert ct1 != ct2
        ok("IV acak tiap enkripsi -> pesan sama = ciphertext berbeda")
    except AssertionError as e:
        fail("IV acak per enkripsi", str(e))

    try:
        # Dua blok plaintext identik -> ciphertext blok 1 dan 2 harus berbeda
        pesan = b'SamaSamaSamaSama' + b'SamaSamaSamaSama'
        ct, iv = cbc.enkripsi(pesan)
        assert ct[:8] != ct[8:16]
        ok("Dua blok plaintext identik -> ciphertext blok berbeda (CBC chaining)")
    except AssertionError as e:
        fail("CBC chaining", str(e))

    try:
        pesan = b'Test kunci salah'
        ct, iv = cbc.enkripsi(pesan)
        cipher_salah = CipherForge(b'KunciYangSalah!!')
        cbc_salah    = ModeCBC(cipher_salah)
        try:
            hasil = cbc_salah.dekripsi(ct, iv)
            assert hasil != pesan
        except ValueError:
            pass  # padding error = expected
        ok("Kunci salah -> padding error atau plaintext rusak")
    except AssertionError as e:
        fail("Kunci salah terdeteksi", str(e))

    try:
        for n in [1, 7, 8, 9, 15, 16, 17, 63, 64, 65, 255, 1000]:
            data   = bytes_acak(n)
            ct, iv = cbc.enkripsi(data)
            pt     = cbc.dekripsi(ct, iv)
            assert pt == data
        ok("CBC benar untuk berbagai panjang data (1, 7, 8, 16 ... 1000 byte)")
    except AssertionError as e:
        fail("CBC berbagai panjang", str(e))


# =================================================================
# 7. Mode CTR
# =================================================================
def test_ctr():
    bagian("7. Mode CTR (Counter Mode)")

    kunci  = b'KunciCTRTest1234'
    cipher = CipherForge(kunci)
    ctr    = ModeCTR(cipher)

    try:
        for pesan in [b'Halo', b'A'*8, bytes_acak(500), b'\xFF'*1000]:
            ct, nonce = ctr.enkripsi(pesan)
            pt        = ctr.dekripsi(ct, nonce)
            assert pt == pesan
        ok("CTR enkripsi/dekripsi 4 pesan berbeda berhasil")
    except Exception as e:
        fail("CTR bolak-balik", str(e))

    try:
        # CTR tidak perlu padding -> panjang output = panjang input
        for n in [1, 3, 7, 8, 9, 13, 100, 333]:
            data  = bytes_acak(n)
            ct, _ = ctr.enkripsi(data)
            assert len(ct) == n
        ok("CTR: panjang ciphertext = panjang plaintext (tidak ada padding)")
    except AssertionError as e:
        fail("CTR panjang output", str(e))

    try:
        nonce = bytes_acak(4)
        data  = bytes_acak(64)
        ct1, _ = ctr.enkripsi(data, nonce)
        ct2, _ = ctr.enkripsi(data, nonce)
        # Nonce sama -> ciphertext sama (CTR deterministik)
        assert ct1 == ct2
        ok("CTR deterministik: nonce sama + data sama = ciphertext sama")
    except AssertionError as e:
        fail("CTR deterministik", str(e))

    try:
        m = pilih_mode('CBC', kunci)
        assert isinstance(m, ModeCBC)
        m = pilih_mode('CTR', kunci)
        assert isinstance(m, ModeCTR)
        ok("pilih_mode('CBC') -> ModeCBC, pilih_mode('CTR') -> ModeCTR")
    except AssertionError as e:
        fail("pilih_mode factory", str(e))

    try:
        pilih_mode('ECB', kunci)  # ECB tidak didukung
        fail("Mode tidak valid", "Harusnya raise ValueError untuk 'ECB'")
    except ValueError:
        ok("Mode tidak dikenal -> ValueError")


# =================================================================
# 8. Integration Test End-to-End
# =================================================================
def test_integrasi():
    bagian("8. Integration Test (End-to-End)")

    try:
        kunci = b'KunciIntegrasi16'
        cbc   = pilih_mode('CBC', kunci)
        pesan = "Halo! Ini pesan dengan emoji 🔐 dan karakter UTF-8".encode('utf-8')
        ct, iv = cbc.enkripsi(pesan)
        pt     = cbc.dekripsi(ct, iv)
        assert pt == pesan
        ok(f"[CBC] Enkripsi teks UTF-8 dengan emoji ({len(pesan)} byte -> {len(ct)} byte)")
    except Exception as e:
        fail("[CBC] Teks UTF-8", str(e))

    try:
        kunci = b'KunciGambar12345'
        ctr   = pilih_mode('CTR', kunci)
        # Simulasi file gambar PNG (header + data acak)
        data_gambar = b'\x89PNG\r\n\x1a\n' + bytes_acak(1000)
        ct, nonce = ctr.enkripsi(data_gambar)
        pt        = ctr.dekripsi(ct, nonce)
        assert pt == data_gambar
        ok(f"[CTR] Enkripsi file gambar (binary) {len(data_gambar)} byte berhasil")
    except Exception as e:
        fail("[CTR] Data binary/gambar", str(e))

    try:
        kunci = b'DataBesarTest123'
        cbc   = pilih_mode('CBC', kunci)
        data  = bytes_acak(50 * 1024)  # 50 KB
        ct, iv = cbc.enkripsi(data)
        pt     = cbc.dekripsi(ct, iv)
        assert pt == data
        ok("[CBC] Data besar 50 KB berhasil dienkripsi dan didekripsi")
    except Exception as e:
        fail("[CBC] Data besar 50 KB", str(e))

    try:
        kunci = b'ZeroPlainKunci12'
        cbc   = pilih_mode('CBC', kunci)
        data  = bytes(64)  # semua nol
        ct, iv = cbc.enkripsi(data)
        # Ciphertext tidak boleh sama dengan plaintext
        assert ct[:len(data)] != data
        pt = cbc.dekripsi(ct, iv)
        assert pt == data
        ok("[CBC] Plaintext semua nol tetap dienkripsi dengan benar")
    except AssertionError as e:
        fail("[CBC] Plaintext semua nol", str(e))


# =================================================================
# MAIN
# =================================================================
if __name__ == '__main__':
    print(f"\n{TEBAL}{'='*55}")
    print(f"  CipherForge - Unit Test")
    print(f"{'='*55}{RESET}")

    test_utils()
    test_fungsi_kripto()
    test_key_schedule()
    test_feistel()
    test_padding()
    test_cbc()
    test_ctr()
    test_integrasi()

    total = lulus + gagal
    print(f"\n{TEBAL}{'='*55}{RESET}")
    if gagal == 0:
        print(f"{HIJAU}{TEBAL}  SEMUA {total} TEST LULUS ✓{RESET}")
    else:
        print(f"{MERAH}{TEBAL}  {gagal}/{total} TEST GAGAL{RESET}  ({HIJAU}{lulus} lulus{RESET})")
    print(f"{TEBAL}{'='*55}{RESET}\n")

    sys.exit(0 if gagal == 0 else 1)
