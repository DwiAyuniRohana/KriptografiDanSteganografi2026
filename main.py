"""
main.py
LiveShop Secure - simulasi CRUD platform live commerce & afiliasi kreator
dengan penyimpanan data pribadi terenkripsi Stream XOR di MySQL.
Jalankan:  python main.py
"""

import getpass

import mysql.connector

import db
from crypto_xor import StreamXOR


# ---------------- util ----------------
def rp(n):
    return "Rp" + f"{int(n):,}".replace(",", ".")


def ask(label, default=None):
    while True:
        v = input(f"{label}" + (f" [{default}]" if default else "") + ": ").strip()
        if v:
            return v
        if default is not None:
            return default
        print("  Wajib diisi.")


def ask_int(label, minimum=0):
    while True:
        try:
            n = int(ask(label))
            if n >= minimum:
                return n
            print(f"  Minimal {minimum}.")
        except ValueError:
            print("  Harus berupa angka.")


def ask_choice(label, options):
    while True:
        v = ask(f"{label} ({'/'.join(options)})").upper()
        if v in options:
            return v
        print("  Pilihan tidak valid.")


def mask_hp(hp):
    return hp[:4] + "*" * max(len(hp) - 8, 0) + hp[-4:] if len(hp) > 8 else "****"


def mask_rek(r):
    return "*" * (len(r) - 4) + r[-4:] if len(r) > 4 else "****"


def show_pesanan(p, detail=False):
    if not p["valid"]:
        print(f"#{p['id']} {p['kode']} | {p['status']} | "
              f"!! DATA TIDAK VALID (kunci salah / data dimodifikasi)")
        return
    hp = p["hp"] if detail else mask_hp(p["hp"])
    print(f"#{p['id']} {p['kode']} | {p['status']:<8} | @{p['kreator']} | "
          f"{p['produk']} x{p['qty']} = {rp(p['total'])} | {p['metode']}")
    print(f"     Pembeli: {p['pembeli']} | HP: {hp}")
    print(f"     Alamat : {p['alamat'] if detail else p['alamat'][:18] + '...'}")


def menu():
    print("""
=============== LIVESHOP SECURE (Live Commerce + Stream XOR) ===============
 KREATOR               PRODUK                    PESANAN
  1. Tambah kreator     3. Tambah produk          6. Checkout pesanan        (Create)
  2. Lihat kreator      4. Lihat produk           7. Lihat pesanan           (Read)
                        5. Ubah harga/stok        8. Cari pesanan by no. HP  (Read)
                           (Update)               9. Ubah HP/alamat          (Update)
 LAPORAN & KEAMANAN                              10. Ubah status pesanan     (Update)
 12. Laporan penjualan & komisi kreator          11. Hapus pesanan BATAL     (Delete)
 13. Lihat data mentah terenkripsi
 14. Verifikasi integritas semua pesanan          0. Keluar""")


def main():
    key = getpass.getpass("Masukkan kunci rahasia (tidak ditampilkan): ")
    if not key:
        print("Kunci tidak boleh kosong.")
        return
    c = StreamXOR(key)

    while True:
        menu()
        pilih = input("Pilih menu: ").strip()
        try:
            if pilih == "1":
                uname = ask("Username kreator (mis. @nama.live)")
                nid = db.create_kreator(c, uname, ask("Nama lengkap"),
                                        ask("No. HP"), ask("Rekening (mis. BCA 1234567890)"))
                print(f"Kreator tersimpan (id={nid}).")

            elif pilih == "2":
                for k in db.list_kreator(c):
                    print(f"#{k['id']} {k['username']} | {k['nama']} | "
                          f"{mask_hp(k['hp'])} | {mask_rek(k['rekening'])}")

            elif pilih == "3":
                pid = db.create_produk(
                    ask("SKU (mis. SKU-XXX-005)").upper(), ask("Nama produk"),
                    ask_int("Harga (Rp)", 1), ask_int("Stok awal"),
                    ask_int("Komisi kreator (%)"))
                print(f"Produk tersimpan (id={pid}).")

            elif pilih == "4":
                for (i, sku, n, h, s, km) in db.list_produk():
                    print(f"#{i} {sku} | {n} | {rp(h)} | stok {s} | komisi {km}%")

            elif pilih == "5":
                pid = ask_int("ID produk", 1)
                ok = db.update_produk(pid, ask_int("Harga baru (Rp)", 1),
                                      ask_int("Stok baru"))
                print("Produk diperbarui." if ok else "ID produk tidak ditemukan.")

            elif pilih == "6":
                for k in db.list_kreator(c):
                    print(f"  kreator #{k['id']} = {k['username']}")
                kid = ask_int("ID kreator (sesi live asal pesanan)", 1)
                for (i, sku, n, h, s, km) in db.list_produk():
                    print(f"  produk #{i} = {n} ({rp(h)}, stok {s})")
                pid = ask_int("ID produk", 1)
                qty = ask_int("Jumlah", 1)
                metode = ask_choice("Metode bayar", db.METODE)
                nid, kode, total = db.checkout(
                    c, kid, pid, qty, metode, ask("Nama pembeli"),
                    ask("No. HP pembeli"), ask("Alamat pengiriman"))
                print(f"Checkout berhasil: {kode} (id={nid}), total {rp(total)}.")

            elif pilih == "7":
                raw = input("ID pesanan untuk detail lengkap (Enter = semua, disamarkan): ").strip()
                if raw:
                    p = db.get_pesanan(c, int(raw))
                    show_pesanan(p, detail=True) if p else print("ID tidak ditemukan.")
                else:
                    rows = db.read_pesanan(c)
                    for p in rows:
                        show_pesanan(p)
                    if not rows:
                        print("(data kosong)")

            elif pilih == "8":
                rows = db.search_by_hp(c, ask("No. HP pembeli (format bebas)"))
                for p in rows:
                    show_pesanan(p)
                if not rows:
                    print("Tidak ditemukan.")

            elif pilih == "9":
                pid = ask_int("ID pesanan", 1)
                ok = db.update_kontak(c, pid, ask("No. HP baru"), ask("Alamat baru"))
                print("Kontak diperbarui." if ok else "ID tidak ditemukan.")

            elif pilih == "10":
                pid = ask_int("ID pesanan", 1)
                baru = ask_choice("Status baru", tuple(db.STATUS_FLOW))
                k = db.update_status(c, pid, baru)
                if k is None:
                    print("ID tidak ditemukan.")
                else:
                    print(f"Status menjadi {baru}." +
                          (f" Komisi kreator dibuat: {rp(k)}." if baru == "SELESAI" else "") +
                          (" Stok dikembalikan." if baru == "BATAL" else ""))

            elif pilih == "11":
                pid = ask_int("ID pesanan BATAL yang dihapus", 1)
                if input("Yakin? (y/n): ").lower() == "y":
                    n = db.delete_pesanan(pid)
                    print("Pesanan dihapus." if n else "ID tidak ditemukan.")

            elif pilih == "12":
                print(f"\n{'Kreator':<18}{'Pesanan':>8}{'GMV':>16}{'Komisi':>14}")
                for (u, n, g, km) in db.laporan_kreator():
                    print(f"{u:<18}{n:>8}{rp(g):>16}{rp(km):>14}")

            elif pilih == "13":
                for (i, kode, st, pe, he, ae, idx, mac) in db.read_raw():
                    print(f"\n#{i} {kode} [{st}]\n  pembeli_enc: {pe}\n  hp_enc     : {he}\n"
                          f"  alamat_enc : {ae}\n  hp_idx     : {idx}\n  mac        : {mac}")

            elif pilih == "14":
                for (i, kode, ok) in db.verify_all(c):
                    print(f"pesanan #{i} {kode} -> {'OK' if ok else 'TIDAK VALID'}")

            elif pilih == "0":
                print("Sampai jumpa!")
                break
            else:
                print("Menu tidak valid.")
        except ValueError as e:
            print(f"Input/data tidak valid: {e}")
        except mysql.connector.Error as err:
            print(f"Kesalahan database: {err}")


if __name__ == "__main__":
    main()
