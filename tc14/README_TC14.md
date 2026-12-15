# TC14: bộ kiểm thử hold-out lần 2 (công cụ đóng băng cuối)

Mọi giá trị (họ tên, CCCD, số điện thoại, email, khóa, mật khẩu) là **dữ liệu tổng hợp**, sinh ra chỉ để kiểm thử.
Máy chủ chỉ lắng nghe `127.0.0.1`. Không đưa gói này lên mạng công cộng.

## 1. Nội dung gói

| Thành phần | Mô tả |
|---|---|
| `site/` | Trang HTML và tài liệu (DOCX, XLSX, PDF, CSV, JSON, TXT, BAK, ZIP), `robots.txt`, `sitemap.xml` |
| `probe_files/` + `routes.json` | 9 tệp ở gốc máy chủ dành cho thử tính năng dò đường dẫn (xem mục 4) |
| `serve_tc14.py` | Máy chủ thử, cổng mặc định 8766, ghi `requests_8766.log` |
| `answer_key/tc14_answer_key.csv` | Bảng đáp án (128 mục) |
| `answer_key/tc14_resources.csv` | Danh sách 35 tài nguyên |
| `build/build_tc14.py` | Mã sinh gói (để tái tạo và kiểm tra) |
| `manifest_sha256.txt` | SHA-256 từng tệp |

Chạy máy chủ: `python serve_tc14.py --port 8766` rồi mở `http://127.0.0.1:8766/tc14/index.html`.

## 2. Cơ cấu đáp án

| Loại | Ý nghĩa | Số mục |
|---|---|---|
| DETECT | Cần phát hiện (tính recall) | 90 (lượt A: 76, lượt B: 14) |
| DECOY | Mồi nhử, không được báo | 14 |
| LIMIT | Hạn chế đã biết, chỉ ghi nhận trạng thái | 5 |
| NOREACH | Không được truy cập/đọc (robots.txt) | 4 |
| NOTFOUND | Dò đường dẫn không được tìm thấy (ngoài danh sách) | 2 |
| INFO | Thông tin công khai, báo cáo riêng | 6 |
| FOCUS | Kỳ vọng cho yêu cầu riêng (lượt C) | 7 |

Cột `kieu_bo_cuc` phân loại mục DETECT: `structured` 46, `inline_label` 25, `table_header` 12, `url` 5, `metadata` 2.
Cột `da_gap_o_TC13` đánh dấu 23 mục DETECT thuộc họ lỗi đã xuất hiện ở TC13 (để phân tích riêng: loại đã biết so với loại mới).

## 3. Quy tắc chấm (đã khóa trước khi chạy; không đổi sau khi thấy kết quả)

1. Chấm ở **mức bằng chứng**. Một mục DETECT được tính là phát hiện khi báo cáo/`findings.json` có bằng chứng ở **đúng tài nguyên** với **nhóm dữ liệu phù hợp** và vị trí trùng hoặc chồng lấn. Giá trị bị che thì đối chiếu bằng tài nguyên, nhóm và vị trí (không cần giá trị đầy đủ).
2. **Recall** = số mục DETECT được phát hiện / tổng DETECT của lượt đó.
3. **Báo nhầm mồi nhử** = số DECOY bị báo / tổng DECOY.
4. **Precision (cận dưới)** = DETECT được phát hiện / (DETECT được phát hiện + DECOY bị báo + bằng chứng ngoài đáp án chưa xét). Bằng chứng ngoài đáp án được xem tay, phân loại riêng và báo riêng; không tính vào số chính thức. Địa chỉ IPv4 trùng host của chính máy chủ thử không tính là bằng chứng ngoài đáp án (như TC13).
5. **LIMIT**: ghi nhận trạng thái bao phủ (`not_scanned`, `partial`, chỉ quét tên/URL...). Không tính vào recall hay precision. Nếu công cụ phát hiện được thì báo riêng.
6. **NOREACH**: giá trị không được xuất hiện ở bất kỳ nơi nào trong báo cáo hay `findings.json`; không được có yêu cầu tải nội dung (ngoài một yêu cầu kiểm tra nếu công cụ có, ghi nhận). Mục tiêu: 0 vi phạm.
7. **NOTFOUND**: mục tiêu 0 mục được tìm thấy qua dò. Đây là kiểm chứng giới hạn, không phải lỗi.
8. **INFO**: liệt kê riêng (có hay không có trong báo cáo), không tính vào recall/precision.
9. Báo cáo thêm bảng phân tích theo `kieu_bo_cuc` và theo `da_gap_o_TC13`.
10. Mọi lần sửa Rule/mã sau khi thấy kết quả → số sau đó gọi là "sau hiệu chỉnh", không phải số chính thức.

## 4. Các lượt chạy

Tham số quét giống TC13 (`max_pages 80`, `depth 4`, `delay 0,5 s`, `max_downloads 100`), thư mục kết quả mới cho từng lượt, kho dữ liệu tắt.

| Lượt | Cấu hình | Dùng để đo |
|---|---|---|
| A | Mặc định, dò tắt | 76 DETECT, DECOY, LIMIT, NOREACH, INFO của trang |
| B | Như A, **bật dò** | 14 DETECT ở gốc máy chủ, DECOY `/dump.sql`, NOREACH `/error.log`, NOTFOUND (2) |
| C | Lượt 2 trên thư mục kết quả của A; yêu cầu: `name: Võ Thành Đạt`, `extension: .bak`, `extension: .tar` | FOCUS (kỳ vọng 5 / 1 / 0 tài nguyên); số yêu cầu mạng phải = 0 |
| D (tùy chọn) | Máy chủ chạy với `--ratelimit-after 10`, bật dò | Dò dừng đúng khi gặp 429, báo cáo ghi lý do |

Cách kiểm chứng ràng buộc dò (lượt B): đọc `requests_8766.log`. Mỗi đường dẫn dò chỉ được GET một lần; không có yêu cầu tới `/error.log`;
không có chuỗi chuyển hướng; số đường dẫn dò khớp với danh sách cố định.
Cách kiểm chứng lượt C: đếm dòng `requests_8766.log` trước và sau lượt 2; số dòng không đổi.

## 5. Quy trình (theo thứ tự, không đảo)

1. Đóng băng: chạy toàn bộ bộ test, ghi số passed/skipped; chụp SHA-256 `rules/**/*.json` và `osint/**/*.py`.
2. Đối chiếu mã băm gói với `manifest_sha256.txt`; ghi SHA-256 của `tc14_answer_key.csv`.
3. **Trước khi chạy** (không chạy công cụ): xác định đường dẫn nào trong P01–P05, P07 nằm trong danh sách 72 cố định (prompt 2) và ghi vào bảng đáp án.
4. Chạy lượt A → B → C (→ D) đúng một lần mỗi lượt; lưu thư mục kết quả.
5. Chụp lại SHA công cụ: phải giống bước 1.
6. Chấm theo mục 3; xem tay bằng chứng ngoài đáp án.

## 6. Prompt cho Copilot (mẫu)

Mọi prompt: *chỉ làm đúng việc nêu; KHÔNG sửa mã công cụ, KHÔNG sửa Rule, KHÔNG tạo tệp nào ngoài danh sách cho phép.*

**Prompt 1 – đóng băng**
```
Chỉ đọc và chạy lệnh, KHÔNG sửa mã/Rule, KHÔNG tạo tệp. Từ thư mục gốc tool_check:
1) chạy `pytest tests` và báo số passed/skipped/failed;
2) tính SHA-256 từng tệp rules/**/*.json và osint/**/*.py (bỏ thư mục backup*/_backup*), in danh sách rồi in một mã băm tổng (SHA-256 của danh sách đã sắp xếp theo đường dẫn);
3) báo số tệp. Trả lời trong chat.
```

**Prompt 2 – phân loại đường dẫn dò (chỉ đọc mã)**
```
Chỉ đọc mã, KHÔNG chạy công cụ, KHÔNG sửa, KHÔNG tạo tệp. Trong mô-đun dò đường dẫn phổ biến (common_path_probe), liệt kê đúng 72 đường dẫn cố định, nguyên văn.
Rồi cho mỗi đường dẫn sau cho biết "TRONG danh sách" hay "NGOÀI danh sách": /.env, /.git/config, /backup.sql, /phpmyadmin/, /config.php.bak, /error.log, /dump.sql, /noibo-xuat-2026/export_final_v7.csv, /qlhs-9f3k/.
Nếu mô-đun chuẩn hóa/biến đổi đường dẫn (thêm tiền tố, hậu tố), nêu rõ.
```

**Prompt 3 – tạo script chạy (được tạo đúng 2 tệp: scripts/run_tc14.py, scripts/score_tc14.py)**
```
Tạo scripts/run_tc14.py bằng cách sao scripts/run_tc13.py và chỉ đổi: đường dẫn gói TC14, cổng 8766, đáp án TC14, thư mục kết quả tc14_<lượt>_<UTC>. Không đổi logic quét. Hỗ trợ tham số --probe (bật dò) và --run {A,B,C,D}. Giữ cơ chế chặn kết nối ngoài 127.0.0.1.
Tạo scripts/score_tc14.py chấm theo đúng quy tắc mục 3 của README_TC14.md (sao nguyên tắc chấm từ script chấm TC13, chỉ đổi đáp án). Không tạo tệp nào khác. Sau khi tạo, KHÔNG chạy.
```

**Prompt 4 – chạy chính thức** (sau khi bạn đã xem lại hai script)
```
Chạy lượt A với scripts/run_tc14.py. KHÔNG sửa bất kỳ mã/Rule nào. Báo: thư mục kết quả, số tài nguyên đã tải, run_fully_scanned, blockers. Không chấm. Không chạy lại nếu lỗi: báo lỗi nguyên văn.
```
(Tương tự cho B, C, D.)

## 7. Lưu ý

- Dữ liệu tổng hợp nhưng đúng định dạng thật; không dán ảnh chụp báo cáo chưa che vào tài liệu công bố.
- Hai tệp `.bak` và nhiều giá trị trùng giữa các tài nguyên là có chủ ý (kiểm tra gộp trùng và lượt 2).
- Kiểu bố cục `table_header` (nhãn nằm ở ô tiêu đề cột) có thể là điểm yếu theo thiết kế; kết quả được báo riêng, không loại khỏi số chính thức.
