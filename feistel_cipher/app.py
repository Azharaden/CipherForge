# app.py
# Backend Flask untuk CipherForge.
# Terima request dari browser, enkripsi/dekripsi datanya, kirim balik hasilnya.
#
# Endpoint yang tersedia:
#   POST /api/encrypt        <- enkripsi teks, file, atau gambar
#   POST /api/decrypt        <- dekripsi kembali ke bentuk asli
#   POST /api/generate-key   <- buat kunci acak
#   GET  /                   <- tampilkan halaman web

import os
import base64
import sys

from flask import Flask, request, jsonify, render_template

sys.path.insert(0, os.path.dirname(__file__))

from crypto import pilih_mode, buat_kunci, ke_hex, dari_hex, bytes_acak

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024  # maksimal upload 10 MB


# -------------------------------------------------------------------------
# Helper kecil-kecil
# -------------------------------------------------------------------------

def kirim_error(pesan, kode=400):
    return jsonify({"sukses": False, "error": pesan}), kode


def parse_kunci(kunci_str):
    kunci_str = kunci_str.strip()
    if not kunci_str:
        raise ValueError("Kunci tidak boleh kosong")
    if len(kunci_str) < 4:
        raise ValueError("Kunci terlalu pendek (minimal 4 karakter)")

    # Coba parse sebagai hex, kalau gagal langsung encode as UTF-8
    try:
        return dari_hex(kunci_str)
    except Exception:
        return kunci_str.encode('utf-8')


def enkripsi_data(data_bytes, kunci, mode):
    cipher_mode = pilih_mode(mode, kunci)

    if mode.upper() == 'CBC':
        ciphertext, iv = cipher_mode.enkripsi(data_bytes)
        return {
            "ciphertext_b64": base64.b64encode(ciphertext).decode(),
            "ciphertext_hex": ke_hex(ciphertext),
            "iv_hex":         ke_hex(iv),
            "nonce_hex":      None,
            "mode":           "CBC",
            "ukuran_asli":    len(data_bytes),
            "ukuran_terenkripsi": len(ciphertext),
        }
    else:  # CTR
        ciphertext, nonce = cipher_mode.enkripsi(data_bytes)
        return {
            "ciphertext_b64": base64.b64encode(ciphertext).decode(),
            "ciphertext_hex": ke_hex(ciphertext),
            "iv_hex":         None,
            "nonce_hex":      ke_hex(nonce),
            "mode":           "CTR",
            "ukuran_asli":    len(data_bytes),
            "ukuran_terenkripsi": len(ciphertext),
        }


def dekripsi_data(ciphertext, kunci, mode, iv_hex=None, nonce_hex=None):
    cipher_mode = pilih_mode(mode, kunci)

    if mode.upper() == 'CBC':
        if not iv_hex:
            raise ValueError("IV harus disertakan untuk mode CBC")
        iv = dari_hex(iv_hex)
        return cipher_mode.dekripsi(ciphertext, iv)
    else:
        if not nonce_hex:
            raise ValueError("Nonce harus disertakan untuk mode CTR")
        nonce = dari_hex(nonce_hex)
        return cipher_mode.dekripsi(ciphertext, nonce)


# =========================================================================
# ROUTES
# =========================================================================

@app.route('/')
def halaman_utama():
    return render_template('index.html')


@app.route('/api/generate-key', methods=['POST'])
def generate_key():
    try:
        data = request.get_json(silent=True) or {}
        bits = int(data.get('bits', 128))
        if bits not in (64, 128, 192, 256):
            bits = 128

        kunci = buat_kunci(bits)
        return jsonify({
            "sukses":   True,
            "key_hex":  ke_hex(kunci),
            "key_bits": bits,
        })
    except Exception as e:
        return kirim_error(str(e))


@app.route('/api/encrypt', methods=['POST'])
def encrypt():
    try:
        # Ambil parameter dari form atau JSON
        if request.content_type and 'multipart' in request.content_type:
            kunci_str = request.form.get('key', '').strip()
            mode      = request.form.get('mode', 'CBC').strip().upper()
            tipe_input = request.form.get('type', 'text').strip().lower()
        else:
            data_json  = request.get_json(silent=True) or {}
            kunci_str  = data_json.get('key', '').strip()
            mode       = data_json.get('mode', 'CBC').strip().upper()
            tipe_input = data_json.get('type', 'text').strip().lower()

        if mode not in ('CBC', 'CTR'):
            return kirim_error(f"Mode tidak valid: '{mode}'. Pilih CBC atau CTR")

        kunci = parse_kunci(kunci_str)

        # Ambil data yang mau dienkripsi
        if tipe_input == 'text':
            teks = request.form.get('text') or (request.get_json(silent=True) or {}).get('text', '')
            if not teks:
                return kirim_error("Teks tidak boleh kosong")
            plaintext = teks.encode('utf-8')
            mime_type = 'text/plain'
            nama_file = 'decrypted.txt'

        elif tipe_input in ('file', 'image'):
            file_upload = request.files.get('file')
            if not file_upload or file_upload.filename == '':
                return kirim_error("File tidak boleh kosong")
            plaintext = file_upload.read()
            mime_type = file_upload.content_type or 'application/octet-stream'
            nama_file = file_upload.filename or 'file'

            if not plaintext:
                return kirim_error("File yang diupload kosong")
        else:
            return kirim_error(f"Tipe tidak valid: '{tipe_input}'")

        # Enkripsi
        hasil = enkripsi_data(plaintext, kunci, mode)
        hasil.update({
            "sukses":    True,
            "tipe":      tipe_input,
            "mime_type": mime_type,
            "nama_file": nama_file,
        })
        return jsonify(hasil)

    except Exception as e:
        return kirim_error(f"Enkripsi gagal: {str(e)}")


@app.route('/api/decrypt', methods=['POST'])
def decrypt():
    try:
        data = request.get_json(silent=True) or {}

        kunci_str   = (data.get('key') or '').strip()
        mode        = (data.get('mode') or 'CBC').strip().upper()
        ct_b64      = (data.get('ciphertext_b64') or '').strip()
        ct_hex      = (data.get('ciphertext_hex') or '').strip()
        iv_hex      = (data.get('iv_hex') or '').strip() or None
        nonce_hex   = (data.get('nonce_hex') or '').strip() or None
        tipe_output = (data.get('type') or 'text').strip().lower()
        mime_type   = (data.get('mime_type') or 'text/plain').strip()
        nama_file   = (data.get('filename') or 'decrypted').strip()

        # Validasi
        if mode not in ('CBC', 'CTR'):
            return kirim_error(f"Mode tidak valid: '{mode}'")
        if mode == 'CBC' and not iv_hex:
            return kirim_error("IV diperlukan untuk mode CBC")
        if mode == 'CTR' and not nonce_hex:
            return kirim_error("Nonce diperlukan untuk mode CTR")

        # Decode ciphertext
        if ct_b64:
            ciphertext = base64.b64decode(ct_b64)
        elif ct_hex:
            ciphertext = dari_hex(ct_hex)
        else:
            return kirim_error("Ciphertext (b64 atau hex) harus disertakan")

        kunci     = parse_kunci(kunci_str)
        plaintext = dekripsi_data(ciphertext, kunci, mode, iv_hex, nonce_hex)

        # Kirim hasil sesuai tipe output
        if tipe_output == 'text':
            try:
                teks_hasil = plaintext.decode('utf-8')
            except UnicodeDecodeError:
                teks_hasil = plaintext.decode('latin-1', errors='replace')

            return jsonify({
                "sukses":         True,
                "tipe":           "text",
                "plaintext":      teks_hasil,
                "plaintext_b64":  base64.b64encode(plaintext).decode(),
                "ukuran":         len(plaintext),
            })
        else:
            # File atau gambar: kirim sebagai base64
            # Perbaiki ekstensi file kalau perlu
            peta_ekstensi = {
                'image/png': '.png', 'image/jpeg': '.jpg',
                'image/gif': '.gif', 'image/bmp': '.bmp',
                'image/webp': '.webp', 'text/plain': '.txt',
            }
            ext = peta_ekstensi.get(mime_type, '')
            if ext and not nama_file.endswith(ext):
                nama_file = os.path.splitext(nama_file)[0] + ext

            return jsonify({
                "sukses":        True,
                "tipe":          tipe_output,
                "plaintext_b64": base64.b64encode(plaintext).decode(),
                "mime_type":     mime_type,
                "nama_file":     nama_file,
                "ukuran":        len(plaintext),
            })

    except Exception as e:
        return kirim_error(f"Dekripsi gagal: {str(e)}")


# =========================================================================
# Jalankan server
# =========================================================================

if __name__ == '__main__':
    print("\n" + "="*50)
    print("  CipherForge - Web Enkripsi & Dekripsi")
    print("  Buka browser: http://localhost:5000")
    print("="*50 + "\n")
    app.run(debug=True, host='0.0.0.0', port=5000)
