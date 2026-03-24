# CipherForge v1.0
**Custom Feistel Network Block Cipher — Web Application**

## Spesifikasi Algoritma

| Parameter | Nilai |
|---|---|
| Arsitektur | Feistel Network |
| Block Size | 64-bit (8 byte) |
| Key Size | 128-bit (16 byte) |
| Rounds | 16 ronde |
| Mode | CBC & CTR |
| Padding | PKCS7 |

## 4 Fungsi Kriptografi

1. **XOR** — key mixing bitwise
2. **S-Box** — substitusi 256-entry (confusion)
3. **P-Box** — permutasi 32-bit (diffusion)
4. **RotateLeft** — rotasi bit circular

## Cara Menjalankan Lokal

```bash
pip install -r requirements.txt
python app.py
# Buka: http://localhost:5000
```

## Testing

```bash
python test_cipher.py
# 43/43 tests passed ✓
```
## Fitur

- Enkripsi/dekripsi **teks langsung**
- Enkripsi/dekripsi **file .txt**
- Enkripsi/dekripsi **gambar** (PNG/JPG/GIF/BMP/WebP)
- Dua mode: **CBC** dan **CTR**
- Auto-generate random key
- Download hasil sebagai file **.cf** (JSON)
