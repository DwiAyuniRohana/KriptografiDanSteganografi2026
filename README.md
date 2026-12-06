# LiveShop Secure
### Simulasi CRUD MySQL untuk Platform Live Commerce & Afiliasi Kreator dengan Kriptografi Stream XOR

Tugas Sesi 6 – Implementasi Kriptografi.

## 1. Studi Kasus
Live commerce (belanja lewat siaran langsung kreator) kini menjadi salah satu motor
utama e-commerce Indonesia. Dalam model ini, kreator berjualan lewat sesi live dan
mendapat **komisi afiliasi** dari tiap pesanan yang selesai. Platform menyimpan data
pribadi yang sensitif: nama dan alamat pembeli, nomor HP, serta rekening kreator.
Data tersebut wajib dilindungi (sejalan dengan UU Perlindungan Data Pribadi), dan data
transaksi (total, status) tidak boleh dimanipulasi karena memengaruhi komisi.

**LiveShop Secure** menyimpan data pribadi **terenkripsi Stream XOR** di MySQL dan
menambahkan **HMAC** untuk mendeteksi manipulasi data transaksi.

## 2. Fitur
| Fitur | Keterangan |
|-------|-----------|
| Create | Tambah kreator, produk, dan **checkout pesanan** (data pribadi dienkripsi) |
| Read | Daftar pesanan (HP & alamat disamarkan), detail lengkap per ID, data mentah terenkripsi |
| Read (pencarian) | Cari riwayat pesanan lewat nomor HP tanpa mendekripsi seluruh tabel (*blind index*) |
| Update | Ubah harga/stok produk, ubah HP/alamat pesanan, ubah status pesanan |
| Delete | Hapus pesanan berstatus BATAL (hak penghapusan data pribadi) |
| Anti overselling | Pengurangan stok atomik dalam transaksi (relevan untuk flash sale 12.12) |
| Komisi otomatis | Komisi kreator dibuat saat pesanan SELESAI, dihitung dari % komisi produk |
| Laporan | Rekap pesanan, GMV, dan komisi per kreator (JOIN + GROUP BY) |
| Verifikasi integritas | Deteksi baris yang dimodifikasi langsung lewat SQL atau kunci yang salah |

## 3. Struktur Database
```
kreator (1) ──< pesanan >── (1) produk
   │                │
   └──────< komisi >┘   (komisi 1:1 dengan pesanan SELESAI)
```
- `kreator`: username, nama_enc, hp_enc, rekening_enc
- `produk`: sku, nama, harga, stok, komisi_persen (data katalog, tidak dienkripsi)
- `pesanan`: kode, kreator_id, produk_id, qty, total, metode, status,
  pembeli_enc, hp_enc, alamat_enc, hp_idx (blind index), mac (HMAC)
- `komisi`: pesanan_id, kreator_id, jumlah

Kolom berakhiran `_enc` berisi `hex(nonce + ciphertext)`.

## 4. Alur Status Pesanan
```
DIPROSES ──> DIKIRIM ──> SELESAI  (komisi kreator dibuat otomatis)
    │            │
    └────────────┴──────> BATAL   (stok dikembalikan; boleh dihapus)
```

## 5. Penjelasan Kriptografi
1. **Turunan kunci**: PBKDF2-HMAC-SHA256 (100.000 iterasi) → 64 byte, dibagi menjadi
   kunci enkripsi dan kunci MAC. Kunci tidak disimpan di kode/database; diminta saat
   aplikasi berjalan.
2. **Stream XOR**: `keystream_i = SHA256(kunci_enkripsi || nonce || i)`,
   `ciphertext = plaintext XOR keystream`, dekripsi memakai operasi yang sama karena
   `(P XOR K) XOR K = P`. Nonce acak 16 byte dibuat tiap enkripsi, sehingga data yang
   sama menghasilkan ciphertext berbeda.
3. **Integritas (encrypt-then-MAC)**: Stream XOR tidak mendeteksi perubahan data.
   Tiap pesanan diberi `HMAC-SHA256(id, kode, kreator, produk, qty, total, metode,
   status, kolom terenkripsi)`. Mengubah `status` atau `total` langsung di database
   akan membuat tag tidak cocok sehingga baris ditandai TIDAK VALID dan operasi
   update ditolak.
4. **Blind index**: `HMAC(kunci_mac, no_hp)` pada `hp_idx` memungkinkan pencarian
   `WHERE hp_idx = ...`. Nomor HP dinormalisasi lebih dulu (`+62 813-...` = `0813...`).
5. **Transaksi**: checkout memakai `UPDATE produk SET stok = stok - n WHERE stok >= n`
   (atomik); jika langkah berikutnya gagal, seluruh transaksi di-*rollback*.

## 6. Prasyarat
Python 3.8+, MySQL Server 8.x / MariaDB (aktif), Git.

## 7. Cara Menjalankan
```bash
git clone https://github.com/<username>/<nama-repo>.git
cd <nama-repo>

python -m venv .venv
# Linux/Mac: source .venv/bin/activate    |  Windows: .venv\Scripts\activate
pip install -r requirements.txt

mysql -u root -p < database.sql

# Linux/Mac:          export DB_USER=root ; export DB_PASSWORD=password_anda
# Windows PowerShell: $env:DB_USER="root"; $env:DB_PASSWORD="password_anda"
# Windows CMD:        set DB_USER=root & set DB_PASSWORD=password_anda

python main.py
```
Kunci rahasia data sampel: **`liveshop2026`**.
Variabel opsional: `DB_HOST`, `DB_PORT`, `DB_NAME` (default `db_liveshop`).

## 8. Skenario Demo (untuk laporan/screenshot)
1. Menu **7** → pesanan tampil terdekripsi, HP disamarkan. Isi `1` untuk detail lengkap.
2. Menu **13** → isi database berupa hex acak (tidak terbaca).
3. Menu **6** → checkout produk 2 (Headset) qty 2. Menu **4** → stok berkurang.
4. Coba checkout qty `100000` → ditolak karena stok tidak cukup (anti overselling).
5. Menu **8** → cari pembeli dengan format HP berbeda (`+62 813-5550-0101`).
6. Menu **10** → ubah status `DIPROSES → SELESAI` (ditolak), lalu `DIKIRIM → SELESAI`
   (komisi otomatis). Menu **12** → laporan komisi bertambah.
7. Batalkan pesanan lain (menu **10** → BATAL), stok kembali, lalu hapus (menu **11**).
8. **Simulasi serangan** di MySQL: ubah status paksa agar komisi "terpicu":
   ```sql
   USE db_liveshop;
   UPDATE pesanan SET status = 'SELESAI' WHERE id = 4;
   ```
   Jalankan menu **14** → pesanan #4 `TIDAK VALID`; menu 10 pada #4 ditolak.
9. Jalankan ulang dengan kunci yang salah → semua pesanan `TIDAK VALID`.

## 9. Membuat Ulang Dump
```bash
mysqldump -u root -p db_liveshop > database.sql
```

## 10. Catatan Keamanan
Dibuat untuk pembelajaran. Pada sistem produksi gunakan AES-GCM atau ChaCha20-Poly1305
dan manajemen kunci terpisah (KMS/HSM). Jangan pernah memakai ulang pasangan
(kunci, nonce) pada stream cipher; aplikasi ini membuat nonce acak baru tiap enkripsi.
Data sampel (nama, HP, rekening) adalah data fiktif.
