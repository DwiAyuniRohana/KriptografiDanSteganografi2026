"""
db.py
Lapisan database MySQL untuk LiveShop Secure.

Prinsip:
- Query berparameter (%s)  -> aman dari SQL Injection.
- Data pribadi (nama, HP, alamat, rekening) dienkripsi Stream XOR sebelum disimpan.
- Tiap pesanan diberi tag HMAC yang mencakup total, qty, dan status, sehingga
  perubahan langsung lewat SQL (mis. mengubah status jadi SELESAI) terdeteksi.
- Checkout memakai transaksi + UPDATE atomik pada stok (anti overselling saat flash sale).
- Komisi kreator dibuat otomatis ketika pesanan SELESAI.
"""

import os
import secrets
from datetime import datetime

import mysql.connector

from crypto_xor import StreamXOR

DB_CONFIG = {
    "host": os.environ.get("DB_HOST", "localhost"),
    "port": int(os.environ.get("DB_PORT", "3306")),
    "user": os.environ.get("DB_USER", "root"),
    "password": os.environ.get("DB_PASSWORD", ""),
    "database": os.environ.get("DB_NAME", "db_liveshop"),
}

METODE = ("QRIS", "TRANSFER", "COD", "PAYLATER")
STATUS_FLOW = {
    "DIPROSES": ("DIKIRIM", "BATAL"),
    "DIKIRIM": ("SELESAI", "BATAL"),
    "SELESAI": (),
    "BATAL": (),
}


def get_connection():
    return mysql.connector.connect(**DB_CONFIG)


def norm_hp(hp: str) -> str:
    """Samakan format nomor HP: hanya digit, awalan 62 -> 0."""
    d = "".join(ch for ch in hp if ch.isdigit())
    return "0" + d[2:] if d.startswith("62") else d


# ============================ KREATOR ============================
def create_kreator(c: StreamXOR, username, nama, hp, rekening):
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO kreator (username, nama_enc, hp_enc, rekening_enc) "
            "VALUES (%s, %s, %s, %s)",
            (username, c.encrypt(nama), c.encrypt(norm_hp(hp)), c.encrypt(rekening)),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def list_kreator(c: StreamXOR):
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT id, username, nama_enc, hp_enc, rekening_enc "
                    "FROM kreator ORDER BY id")
        return [{"id": i, "username": u, "nama": c.decrypt(n),
                 "hp": c.decrypt(h), "rekening": c.decrypt(r)}
                for (i, u, n, h, r) in cur.fetchall()]
    finally:
        conn.close()


# ============================ PRODUK ============================
def create_produk(sku, nama, harga, stok, komisi_persen):
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute("INSERT INTO produk (sku, nama, harga, stok, komisi_persen) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    (sku, nama, harga, stok, komisi_persen))
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def list_produk():
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT id, sku, nama, harga, stok, komisi_persen "
                    "FROM produk ORDER BY id")
        return cur.fetchall()
    finally:
        conn.close()


def update_produk(id_, harga, stok):
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT id FROM produk WHERE id=%s", (id_,))
        if not cur.fetchone():
            return False
        cur.execute("UPDATE produk SET harga=%s, stok=%s WHERE id=%s",
                    (harga, stok, id_))
        conn.commit()
        return True
    finally:
        conn.close()


# ============================ PESANAN ============================
def _sign(c, id_, kode, kreator_id, produk_id, qty, total, metode, status,
          pembeli_e, hp_e, alamat_e, idx):
    return c.sign(id_, kode, kreator_id, produk_id, qty, total, metode, status,
                  pembeli_e, hp_e, alamat_e, idx)


_PSELECT = (
    "SELECT p.id, p.kode, p.kreator_id, k.username, p.produk_id, pr.nama, "
    "p.qty, p.total, p.metode, p.status, p.pembeli_enc, p.hp_enc, "
    "p.alamat_enc, p.hp_idx, p.mac "
    "FROM pesanan p JOIN kreator k ON k.id = p.kreator_id "
    "JOIN produk pr ON pr.id = p.produk_id"
)


def _build(c: StreamXOR, r):
    (id_, kode, kid, uname, pid, pnama, qty, total, metode, status,
     pe, he, ae, idx, mac) = r
    valid = c.verify(mac, id_, kode, kid, pid, qty, total, metode, status,
                     pe, he, ae, idx)
    d = {"id": id_, "kode": kode, "kreator": uname, "produk": pnama, "qty": qty,
         "total": total, "metode": metode, "status": status, "valid": valid,
         "pembeli": None, "hp": None, "alamat": None}
    if valid:
        d.update(pembeli=c.decrypt(pe), hp=c.decrypt(he), alamat=c.decrypt(ae))
    return d


def checkout(c, kreator_id, produk_id, qty, metode, pembeli, hp, alamat):
    """CREATE pesanan. Stok dikurangi atomik; gagal -> rollback seluruhnya."""
    if qty <= 0:
        raise ValueError("Jumlah harus lebih dari 0.")
    hp = norm_hp(hp)
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute("UPDATE produk SET stok = stok - %s WHERE id = %s AND stok >= %s",
                    (qty, produk_id, qty))
        if cur.rowcount == 0:
            raise ValueError("Produk tidak ditemukan atau stok tidak mencukupi.")
        cur.execute("SELECT harga FROM produk WHERE id=%s", (produk_id,))
        total = qty * cur.fetchone()[0]
        kode = "ORD" + datetime.now().strftime("%y%m%d") + secrets.token_hex(3).upper()
        status = "DIPROSES"
        idx = c.blind_index(hp)
        enc = (c.encrypt(pembeli), c.encrypt(hp), c.encrypt(alamat))
        cur.execute(
            "INSERT INTO pesanan (kode, kreator_id, produk_id, qty, total, metode, "
            "status, pembeli_enc, hp_enc, alamat_enc, hp_idx, mac) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (kode, kreator_id, produk_id, qty, total, metode, status, *enc, idx, "0" * 64),
        )
        new_id = cur.lastrowid
        mac = _sign(c, new_id, kode, kreator_id, produk_id, qty, total, metode,
                    status, *enc, idx)
        cur.execute("UPDATE pesanan SET mac=%s WHERE id=%s", (mac, new_id))
        conn.commit()
        return new_id, kode, total
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def read_pesanan(c: StreamXOR):
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(_PSELECT + " ORDER BY p.id")
        return [_build(c, r) for r in cur.fetchall()]
    finally:
        conn.close()


def get_pesanan(c: StreamXOR, id_):
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(_PSELECT + " WHERE p.id = %s", (id_,))
        r = cur.fetchone()
        return _build(c, r) if r else None
    finally:
        conn.close()


def search_by_hp(c: StreamXOR, hp):
    """Cari riwayat pesanan pembeli via blind index nomor HP."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(_PSELECT + " WHERE p.hp_idx = %s ORDER BY p.id",
                    (c.blind_index(norm_hp(hp)),))
        return [_build(c, r) for r in cur.fetchall()]
    finally:
        conn.close()


def _lock_row(cur, c, id_):
    """Ambil baris pesanan, kunci, dan verifikasi integritasnya."""
    cur.execute(
        "SELECT kode, kreator_id, produk_id, qty, total, metode, status, "
        "pembeli_enc, hp_enc, alamat_enc, hp_idx, mac "
        "FROM pesanan WHERE id=%s FOR UPDATE", (id_,))
    r = cur.fetchone()
    if not r:
        return None
    (kode, kid, pid, qty, total, metode, status, pe, he, ae, idx, mac) = r
    if not c.verify(mac, id_, kode, kid, pid, qty, total, metode, status, pe, he, ae, idx):
        raise ValueError("Data pesanan tidak valid (kunci salah / data dimodifikasi). "
                         "Operasi dibatalkan.")
    return r


def update_kontak(c, id_, hp, alamat):
    """UPDATE nomor HP & alamat (hanya saat status DIPROSES)."""
    hp = norm_hp(hp)
    conn = get_connection()
    try:
        cur = conn.cursor()
        r = _lock_row(cur, c, id_)
        if r is None:
            return False
        (kode, kid, pid, qty, total, metode, status, pe, _he, _ae, _idx, _mac) = r
        if status != "DIPROSES":
            raise ValueError("Kontak/alamat hanya bisa diubah saat status DIPROSES.")
        he, ae, idx = c.encrypt(hp), c.encrypt(alamat), c.blind_index(hp)
        mac = _sign(c, id_, kode, kid, pid, qty, total, metode, status, pe, he, ae, idx)
        cur.execute("UPDATE pesanan SET hp_enc=%s, alamat_enc=%s, hp_idx=%s, mac=%s "
                    "WHERE id=%s", (he, ae, idx, mac, id_))
        conn.commit()
        return True
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def update_status(c, id_, baru):
    """UPDATE status pesanan mengikuti alur yang sah.
    BATAL  -> stok dikembalikan.
    SELESAI-> komisi kreator dibuat otomatis (return jumlah komisi)."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        r = _lock_row(cur, c, id_)
        if r is None:
            return None
        (kode, kid, pid, qty, total, metode, status, pe, he, ae, idx, _mac) = r
        if baru not in STATUS_FLOW[status]:
            raise ValueError(f"Transisi {status} -> {baru} tidak diizinkan. "
                             f"Yang boleh: {', '.join(STATUS_FLOW[status]) or '(final)'}")
        komisi = 0
        if baru == "BATAL":
            cur.execute("UPDATE produk SET stok = stok + %s WHERE id = %s", (qty, pid))
        elif baru == "SELESAI":
            cur.execute("SELECT komisi_persen FROM produk WHERE id=%s", (pid,))
            komisi = total * cur.fetchone()[0] // 100
            cur.execute("INSERT INTO komisi (pesanan_id, kreator_id, jumlah) "
                        "VALUES (%s, %s, %s)", (id_, kid, komisi))
        mac = _sign(c, id_, kode, kid, pid, qty, total, metode, baru, pe, he, ae, idx)
        cur.execute("UPDATE pesanan SET status=%s, mac=%s WHERE id=%s", (baru, mac, id_))
        conn.commit()
        return komisi
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def delete_pesanan(id_):
    """DELETE data pesanan (hak penghapusan data pribadi) - hanya status BATAL."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT status FROM pesanan WHERE id=%s", (id_,))
        r = cur.fetchone()
        if not r:
            return 0
        if r[0] != "BATAL":
            raise ValueError("Hanya pesanan berstatus BATAL yang boleh dihapus.")
        cur.execute("DELETE FROM pesanan WHERE id=%s", (id_,))
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


# ============================ LAPORAN & RAW ============================
def laporan_kreator():
    """Rekap penjualan SELESAI & komisi per kreator (JOIN + GROUP BY)."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT k.username, COUNT(p.id), COALESCE(SUM(p.total), 0), "
            "COALESCE(SUM(km.jumlah), 0) "
            "FROM kreator k "
            "LEFT JOIN pesanan p ON p.kreator_id = k.id AND p.status = 'SELESAI' "
            "LEFT JOIN komisi km ON km.pesanan_id = p.id "
            "GROUP BY k.id, k.username ORDER BY 3 DESC")
        return [(u, int(n), int(g), int(km)) for (u, n, g, km) in cur.fetchall()]
    finally:
        conn.close()


def read_raw():
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT id, kode, status, pembeli_enc, hp_enc, alamat_enc, hp_idx, mac "
                    "FROM pesanan ORDER BY id")
        return cur.fetchall()
    finally:
        conn.close()


def verify_all(c: StreamXOR):
    return [(p["id"], p["kode"], p["valid"]) for p in read_pesanan(c)]
