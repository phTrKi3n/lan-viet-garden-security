-- Dữ liệu mẫu cho MySQL 8.4: 8 sản phẩm hoa lan (từ server/db.js), 2 tài khoản tách biệt và 3 đơn hàng mẫu
SET NAMES utf8mb4;
USE lan_viet_garden;

INSERT INTO products (slug, name, species, description, care, price, stock, color, accent, featured)
VALUES
  ('ho-diep-trang-ngoc', 'Hồ điệp Trắng Ngọc', 'Hồ điệp', 'Chậu hồ điệp 3 cành hoa trắng tinh khôi, phù hợp trưng bày phòng khách, văn phòng hoặc làm quà tân gia.', 'Tưới 1 lần/tuần, đặt nơi có ánh sáng tán xạ, tránh nắng gắt trực tiếp.', 1250000, 12, '#f7f3f8', '#e8c547', 1),
  ('ho-diep-tim-hoang-gia', 'Hồ điệp Tím Hoàng Gia', 'Hồ điệp', 'Sắc tím đậm sang trọng, cánh hoa dày, giữ hoa bền từ 2 đến 3 tháng.', 'Giữ nhiệt độ 20–28°C, tưới khi giá thể khô mặt.', 1450000, 8, '#8e3c9e', '#f2d16b', 1),
  ('dendro-hong-phan', 'Dendro Hồng Phấn', 'Dendrobium', 'Dendro thân cao, chùm hoa hồng phấn dày đặc, rất dễ chăm cho người mới.', 'Ưa sáng, tưới 2–3 lần/tuần vào mùa nóng.', 420000, 25, '#e48fb4', '#fff1a8', 1),
  ('cattleya-do-ruou', 'Cattleya Đỏ Rượu', 'Cattleya', 'Được mệnh danh "nữ hoàng các loài lan", hoa to, cánh lượn sóng, hương thơm nhẹ.', 'Cần nhiều sáng, để khô ráo giữa các lần tưới.', 890000, 6, '#9b1d3a', '#f4c430', 1),
  ('vanda-xanh-lam', 'Vanda Xanh Lam', 'Vanda', 'Vanda rễ khí sinh, hoa xanh lam hiếm có với vân lưới đặc trưng.', 'Phun ẩm rễ mỗi ngày, treo nơi thoáng gió.', 760000, 10, '#5a6fd6', '#ffffff', 0),
  ('mokara-cam-hoang-hon', 'Mokara Cam Hoàng Hôn', 'Mokara', 'Mokara cam rực rỡ, ra hoa quanh năm, rất hợp cắm bình.', 'Ưa nắng, tưới đều đặn, bón phân loãng hằng tuần.', 380000, 30, '#f08a3c', '#ffe08a', 0),
  ('lan-hai-dom-vang', 'Lan Hài Đốm Vàng', 'Lan hài', 'Lan hài có túi môi độc đáo, lá đốm đẹp, loài lan quý cho người sưu tầm.', 'Ưa bóng râm, giữ giá thể ẩm nhưng không úng.', 1150000, 4, '#d9a521', '#6b3e1f', 0),
  ('oncidium-vu-nu', 'Oncidium Vũ Nữ', 'Oncidium', 'Chùm hoa vàng nhỏ như những vũ nữ đang múa, mang lại may mắn ngày Tết.', 'Ánh sáng vừa phải, tưới khi giá thể gần khô.', 320000, 40, '#f5d000', '#a0522d', 0)
AS new_row
ON DUPLICATE KEY UPDATE
  name = new_row.name,
  species = new_row.species,
  description = new_row.description,
  care = new_row.care,
  price = new_row.price,
  stock = new_row.stock,
  color = new_row.color,
  accent = new_row.accent,
  featured = new_row.featured;

-- Hai tài khoản mẫu tách biệt phục vụ kiểm chứng WB-04 (mật khẩu chỉ dùng demo cục bộ)
INSERT INTO users (id, email, full_name, password_hash, role, failed_logins, locked_until, created_at)
VALUES
  (1, 'an.nguyen@demo.local', 'Nguyễn Văn An', 'pbkdf2:sha256:1000000$3veNvsGXXHZgycA7$436f726e70d0f1bab7c8f5af8741e93be6b192269ed045324c183950a72cb58e', 'customer', 0, NULL, 1775865600000),
  (2, 'binh.tran@demo.local', 'Trần Thị Bình', 'pbkdf2:sha256:1000000$0veCyes7awvkyQig$fe7ff2ad30eb0cf02b8cbf38b7bef85ad157b01ab4c934805d39709d54ad26f4', 'customer', 0, NULL, 1775865600000)
AS new_row
ON DUPLICATE KEY UPDATE
  full_name = new_row.full_name,
  password_hash = new_row.password_hash;

-- Đơn hàng mẫu tách biệt: đơn #1, #2 thuộc An; đơn #3 thuộc Bình
INSERT INTO orders (id, user_id, total, status, phone, address, note, created_at)
VALUES
  (1, 1, 1670000, 'pending', '0901234567', '12 Nguyễn Trãi, Quận 1, TP.HCM', 'Giao buổi sáng giúp tôi', 1775870000000),
  (2, 1, 890000, 'done', '0901234567', '12 Nguyễn Trãi, Quận 1, TP.HCM', 'Gói quà tặng tân gia', 1775950000000),
  (3, 2, 1450000, 'shipping', '0912345678', '88 Trần Phú, Đà Lạt', 'Đơn riêng của Bình - không lộ cho người khác', 1775990000000)
AS new_row
ON DUPLICATE KEY UPDATE
  status = new_row.status;

INSERT IGNORE INTO order_items (order_id, product_id, quantity, unit_price)
VALUES
  (1, 1, 1, 1250000),
  (1, 3, 1, 420000),
  (2, 4, 1, 890000),
  (3, 2, 1, 1450000);
