-- Schema chuẩn hóa cho MySQL 8.4 (chuyển đổi từ server/db.js của repo gốc web_lan_viet)
SET NAMES utf8mb4;

CREATE DATABASE IF NOT EXISTS lan_viet_garden
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE lan_viet_garden;

CREATE TABLE IF NOT EXISTS users (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  email VARCHAR(254) NOT NULL UNIQUE,
  full_name VARCHAR(80) NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('customer', 'admin') NOT NULL DEFAULT 'customer',
  failed_logins INT NOT NULL DEFAULT 0,
  locked_until BIGINT NULL,
  created_at BIGINT NOT NULL,
  CONSTRAINT chk_users_email_len CHECK (CHAR_LENGTH(email) BETWEEN 5 AND 254),
  CONSTRAINT chk_users_name_len CHECK (CHAR_LENGTH(full_name) BETWEEN 2 AND 80)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS sessions (
  id_hash CHAR(64) PRIMARY KEY,
  user_id BIGINT NULL,
  csrf_token CHAR(64) NOT NULL,
  captcha_answer VARCHAR(32) NULL,
  created_at BIGINT NOT NULL,
  last_seen BIGINT NOT NULL,
  CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS products (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  slug VARCHAR(80) NOT NULL UNIQUE,
  name VARCHAR(120) NOT NULL,
  species VARCHAR(80) NOT NULL,
  description TEXT NOT NULL,
  care TEXT NOT NULL,
  price INT NOT NULL,
  stock INT NOT NULL,
  color CHAR(7) NOT NULL,
  accent CHAR(7) NOT NULL,
  featured TINYINT(1) NOT NULL DEFAULT 0,
  CONSTRAINT chk_products_price CHECK (price > 0),
  CONSTRAINT chk_products_stock CHECK (stock >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS orders (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT NOT NULL,
  total INT NOT NULL,
  status ENUM('pending', 'shipping', 'done', 'cancelled') NOT NULL DEFAULT 'pending',
  phone VARCHAR(15) NOT NULL,
  address VARCHAR(200) NOT NULL,
  note VARCHAR(300) NOT NULL DEFAULT '',
  created_at BIGINT NOT NULL,
  CONSTRAINT chk_orders_total CHECK (total > 0),
  CONSTRAINT fk_orders_user FOREIGN KEY (user_id) REFERENCES users(id),
  INDEX idx_orders_user_id (user_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS order_items (
  order_id BIGINT NOT NULL,
  product_id BIGINT NOT NULL,
  quantity INT NOT NULL,
  unit_price INT NOT NULL,
  PRIMARY KEY (order_id, product_id),
  CONSTRAINT chk_order_items_qty CHECK (quantity BETWEEN 1 AND 20),
  CONSTRAINT chk_order_items_price CHECK (unit_price > 0),
  CONSTRAINT fk_order_items_order FOREIGN KEY (order_id) REFERENCES orders(id),
  CONSTRAINT fk_order_items_product FOREIGN KEY (product_id) REFERENCES products(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS contact_messages (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(80) NOT NULL,
  email VARCHAR(254) NOT NULL,
  message TEXT NOT NULL,
  created_at BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS audit_log (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  event VARCHAR(80) NOT NULL,
  user_id BIGINT NULL,
  ip VARCHAR(45) NULL,
  user_agent VARCHAR(255) NULL,
  details TEXT NULL,
  created_at BIGINT NOT NULL,
  INDEX idx_audit_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

DELIMITER $$

DROP TRIGGER IF EXISTS audit_log_no_update$$
CREATE TRIGGER audit_log_no_update
BEFORE UPDATE ON audit_log
FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_log is append-only';
END$$

DROP TRIGGER IF EXISTS audit_log_no_delete$$
CREATE TRIGGER audit_log_no_delete
BEFORE DELETE ON audit_log
FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_log is append-only';
END$$

DROP TRIGGER IF EXISTS order_items_immutable$$
CREATE TRIGGER order_items_immutable
BEFORE UPDATE ON order_items
FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'order_items are immutable';
END$$

DELIMITER ;
