-- Ma trận phân quyền tối thiểu trên MySQL 8.4 (TV3 · DB-03)
-- Tách biệt tài khoản khởi tạo schema (lanviet_migrator), tài khoản ứng dụng (lanviet_app)
-- và tài khoản chỉ đọc danh mục (lanviet_readonly). KHÔNG dùng root cho ứng dụng web.

CREATE USER IF NOT EXISTS 'lanviet_migrator'@'%' IDENTIFIED BY 'DemoMigrator!ChangeMe2026';
GRANT ALL PRIVILEGES ON lan_viet_garden.* TO 'lanviet_migrator'@'%';

CREATE USER IF NOT EXISTS 'lanviet_app'@'%' IDENTIFIED BY 'DemoApp!ChangeMe2026';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'lanviet_app'@'%';

-- Chỉ cấp quyền nghiệp vụ tối thiểu theo từng bảng/cột
GRANT SELECT, UPDATE (stock) ON lan_viet_garden.products TO 'lanviet_app'@'%';
GRANT SELECT, INSERT, UPDATE (password_hash, failed_logins, locked_until) ON lan_viet_garden.users TO 'lanviet_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON lan_viet_garden.sessions TO 'lanviet_app'@'%';
GRANT SELECT, INSERT ON lan_viet_garden.orders TO 'lanviet_app'@'%';
GRANT SELECT, INSERT ON lan_viet_garden.order_items TO 'lanviet_app'@'%';
GRANT INSERT ON lan_viet_garden.contact_messages TO 'lanviet_app'@'%';
GRANT INSERT ON lan_viet_garden.audit_log TO 'lanviet_app'@'%';

CREATE USER IF NOT EXISTS 'lanviet_readonly'@'%' IDENTIFIED BY 'DemoReadOnly!ChangeMe2026';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'lanviet_readonly'@'%';
GRANT SELECT ON lan_viet_garden.products TO 'lanviet_readonly'@'%';

FLUSH PRIVILEGES;
