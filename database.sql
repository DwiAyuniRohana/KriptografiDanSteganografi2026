-- ============================================================
-- Dump database : db_liveshop
-- Aplikasi      : LiveShop Secure (live commerce & afiliasi kreator)
-- Enkripsi      : Stream XOR pada kolom *_enc (hex = nonce + ciphertext)
-- Kunci sampel  : liveshop2026
-- Import        : mysql -u root -p < database.sql
-- ============================================================

CREATE DATABASE IF NOT EXISTS db_liveshop
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE db_liveshop;

SET FOREIGN_KEY_CHECKS = 0;
DROP TABLE IF EXISTS komisi;
DROP TABLE IF EXISTS pesanan;
DROP TABLE IF EXISTS produk;
DROP TABLE IF EXISTS kreator;
SET FOREIGN_KEY_CHECKS = 1;

CREATE TABLE kreator (
  id           INT AUTO_INCREMENT PRIMARY KEY,
  username     VARCHAR(40) NOT NULL UNIQUE,
  nama_enc     TEXT NOT NULL,
  hp_enc       TEXT NOT NULL,
  rekening_enc TEXT NOT NULL,
  created_at   TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE produk (
  id            INT AUTO_INCREMENT PRIMARY KEY,
  sku           VARCHAR(30) NOT NULL UNIQUE,
  nama          VARCHAR(120) NOT NULL,
  harga         INT NOT NULL CHECK (harga > 0),
  stok          INT NOT NULL CHECK (stok >= 0),
  komisi_persen TINYINT NOT NULL CHECK (komisi_persen BETWEEN 0 AND 100)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE pesanan (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  kode        VARCHAR(20) NOT NULL UNIQUE,
  kreator_id  INT NOT NULL,                 -- kreator/sesi live asal pesanan
  produk_id   INT NOT NULL,
  qty         INT NOT NULL CHECK (qty > 0),
  total       INT NOT NULL,
  metode      ENUM('QRIS','TRANSFER','COD','PAYLATER') NOT NULL,
  status      ENUM('DIPROSES','DIKIRIM','SELESAI','BATAL') NOT NULL DEFAULT 'DIPROSES',
  pembeli_enc TEXT NOT NULL,
  hp_enc      TEXT NOT NULL,
  alamat_enc  TEXT NOT NULL,
  hp_idx      CHAR(64) NOT NULL,            -- blind index no. HP untuk pencarian
  mac         CHAR(64) NOT NULL,            -- tag integritas HMAC-SHA256
  created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  KEY idx_hp (hp_idx),
  CONSTRAINT fk_pesanan_kreator FOREIGN KEY (kreator_id) REFERENCES kreator(id),
  CONSTRAINT fk_pesanan_produk  FOREIGN KEY (produk_id)  REFERENCES produk(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE komisi (
  id         INT AUTO_INCREMENT PRIMARY KEY,
  pesanan_id INT NOT NULL UNIQUE,
  kreator_id INT NOT NULL,
  jumlah     INT NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_komisi_pesanan FOREIGN KEY (pesanan_id) REFERENCES pesanan(id),
  CONSTRAINT fk_komisi_kreator FOREIGN KEY (kreator_id) REFERENCES kreator(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO kreator (id, username, nama_enc, hp_enc, rekening_enc) VALUES
  (1, '@dinda.live', '190231adc61f53a599da32d96a7ed5f4a7fcccffbc96dfec0b7b4a007c0a88', '93fe61f605ccbf23c202880727bc4fdd92a67c264825aa2ff89712b6', 'f55a5fea15627f25372ef42020dec678ec519529c6c06dd081dd9894a0c8'),
  (2, '@raka.review', '4c5a3a584ed28ee2728dde5d4da0498413c39088961be421dd59a2a5be', 'ea9371d998c9ccee6b5cbe9ad9d7df098de6b639089eab05972985ea', 'ea6b9b2ffebb5d1d72ee9219a3bc4125a695fef66bbca28065b0c46fe4ea'),
  (3, '@sari.beauty', '2d1c48edb2011725abb2ceeba2a3f211d86264eb6967e691e4e1c265eff6', '6e267f07e67dbfdebab62bb5402f141c59c94c2a7eed29017e7225c3', '65c89b1a98d5f0142e953254e3e979fc343a98e62f2f8e72560e367a6de021d8b181');

INSERT INTO produk (id, sku, nama, harga, stok, komisi_persen) VALUES
  (1, 'SKU-PRF-001', 'Parfum Pria Oud Series 50ml', 129000, 198, 12),
  (2, 'SKU-HDP-002', 'Headset Gaming Wireless', 349000, 59, 8),
  (3, 'SKU-SKN-003', 'Serum Vitamin C 30ml', 89000, 297, 15),
  (4, 'SKU-PWB-004', 'Powerbank 20000mAh', 199000, 99, 10);

INSERT INTO pesanan (id, kode, kreator_id, produk_id, qty, total, metode, status, pembeli_enc, hp_enc, alamat_enc, hp_idx, mac) VALUES
  (1, 'ORD261201A1B2C3', 1, 1, 2, 258000, 'QRIS', 'SELESAI', '1d1d66e9a5ed18069a3d0b7753ad49f401144d34fbcb5fc3c551ab', 'c0c3b023eae571a8610b68989bc8d8af927de33fb2c6324e36aa54f0', 'd92a3ac9bf4b298fb077cb5213d7b59592b0823d798d391981c93c8cd894065ffe92a1d98d419fd65c650451065ad4364c335eb090', 'e01088b91f17df31542a48134266470873e820ee6e6168c49373db5072ec2c9a', '1db03316b6cd11322f6f61ea16665d580376392c24a3327f41e1675c33d43548'),
  (2, 'ORD261202D4E5F6', 2, 2, 1, 349000, 'PAYLATER', 'SELESAI', 'fb2be898eb9d15ddbd988542034c0c5a1eed85ef4ab09dca6e2df786', 'cc6344c206cbd5698063c6782c8a383bf3cbac4812ed5b6ddfbb82aa', 'd83e0cfb3bfb7ddb7e9f1d3a33a7b37ca39a69ed79c6d921703f1798387915099993468e07a437a010171421272ea06bba9a8b4145dbad', '72c2852ec41f4394f6bdc1fe2b827d144474d13c6b3504d1c9ab829c0f78ac21', '45ed853be75a0226acfba8849cb45057c41d5caab2271f73767fdb0b8ff70350'),
  (3, 'ORD261203A7B8C9', 3, 3, 3, 267000, 'COD', 'DIKIRIM', 'e3582fee08ec8b51804bd8d288deb193eb3cd0265e49f0263f602615dc', '4ee91e0a91effe193d8ff5ad405c7fab74524896a30621672ac65f51', '6949ca81cae20d0d3d7b089de612b7fea578ff927fd5d86616067aab6ea9c57a8c1093edc97f0786909603f7d7898cf4d280eb5a84394a88c2ad67d4', 'dcdd8508648226c5927ea71faeb6bbec62da3487dc75aefe7450e4b18b99bc84', '198dd5d408e3fcd07683be8c7000cefa84cf7ce863e132f4850e5c1164030696'),
  (4, 'ORD261203D1E2F3', 1, 4, 1, 199000, 'TRANSFER', 'DIPROSES', '36814cf2c2d8cc6aeb521527c1757fb84e897018f5b61693742e', 'cd544233231677916f4c9782180452b1f2ae3baccef018160d848cf3', '11f11246ee09579d0ec66220e38473f1999e360495b2febaedf10275577fc7b2ba4f50442e44a84bf97e5464c95b01d345', '8abaea639b4eda7871e18cb23b13ea9bc6612d6aa53b0d7cf0c6a5e47c652624', '8403e28518ad0dfd3f704d1f24052acc54a06eceaad612a157a46df5a595d38f'),
  (5, 'ORD261204AA11BB', 2, 1, 1, 129000, 'QRIS', 'BATAL', '9498d29ee8143f28eed830f7ce663d6a4770f96034bd793ad40f4d95', '84cec9f086b4aea2b1c5b588948b44bb491933a6895f0d88c0869da6', '4b9ecff1c7e2001af7d1ca8ebfcd258f11b3e7d99756236333b88136528886186fe774799a11fbf796e132d3a9860946d28910a503d8c6cd', 'ab49a821c7fa1b91cd06c11f8b895abe2ef4173633e0383b34edb7a718af369c', 'beed7d831d8092542dc119597288f5d6091b35276ee6fc6e92af9743a19370ec');

INSERT INTO komisi (pesanan_id, kreator_id, jumlah) VALUES
  (1, 1, 30960),
  (2, 2, 27920);
