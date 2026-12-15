#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dựng web TC14 (dữ liệu tổng hợp) + bảng đáp án.

Mọi giá trị là GIẢ, sinh cho mục đích kiểm thử. Không dùng thông tin của người thật.
Chạy:  python3 build_tc14.py <thư mục đầu ra>
"""
import base64
import csv
import hashlib
import json
import os
import random
import subprocess
import sys
import zipfile

from docx import Document
from openpyxl import Workbook
from PIL import Image, ImageDraw, ImageFont
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
from reportlab.pdfgen import canvas as rl_canvas

OUT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "out")
SITE = os.path.join(OUT, "site")
PROBE = os.path.join(OUT, "probe_files")
KEYDIR = os.path.join(OUT, "answer_key")
for d in (SITE, PROBE, KEYDIR):
    os.makedirs(d, exist_ok=True)

FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
FONT_B = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
pdfmetrics.registerFont(TTFont("DV", FONT))
pdfmetrics.registerFont(TTFont("DVB", FONT_B))

PORT = 8766
BASE = f"http://127.0.0.1:{PORT}"
ORG = "Trung tâm Chuyển đổi số tỉnh Hồng Giang"

# ---------------------------------------------------------------- bí mật giả
rng = random.Random(1411)


def rs(n, alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"):
    while True:
        s = "".join(rng.choice(alphabet) for _ in range(n))
        # tránh chuỗi lặp ký tự / có từ mẫu
        if len(set(s)) > n // 2 and "xxx" not in s.lower() and "example" not in s.lower():
            return s


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


AWS_ID = "AKIA" + rs(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
AWS_SECRET = rs(40, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/")
SLACK = f"xoxb-{rng.randrange(10**11, 10**12)}-{rng.randrange(10**11, 10**12)}-{rs(24)}"
SK_LIVE = "sk_live_" + rs(24)
GOOGLE_KEY = "AIza" + rs(35, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
assert len(GOOGLE_KEY) == 39 and len(AWS_ID) == 20 and len(AWS_SECRET) == 40
GHP = "ghp_" + rs(36)
JWT_HEAD = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
JWT_PAY = b64u(json.dumps({"sub": "svc_sync", "role": "integration", "iss": "portal.noibo.honggiang.local",
                           "iat": 1763890000, "exp": 1763976400}, separators=(",", ":")).encode())
JWT = f"{JWT_HEAD}.{JWT_PAY}.{rs(43, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-')}"
APP_SECRET = rs(32)
JWT_SECRET = rs(48)
APP_KEY = "base64:" + base64.b64encode(rng.randbytes(32)).decode()
SECRET_KEY_BAK = rs(16)

# ---------------------------------------------------------------- đáp án
ITEMS = []  # mỗi phần tử là dict


def item(rid, res, cls, cat, value, where, layout="", seen="", run="A", note="", check="text"):
    ITEMS.append(dict(res=res, cls=cls, cat=cat, value=value, where=where, layout=layout,
                      seen=seen, run=run, note=note, check=check, rid=rid))


RESOURCES = {}  # path -> dict(code, kind, linked, note)


def resource(code, path, linked, note="", cls="CLEAN"):
    RESOURCES[path] = dict(code=code, linked=linked, note=note, cls=cls)


# ---------------------------------------------------------------- tiện ích ghi tệp
def write(path, data, mode="w"):
    full = path
    os.makedirs(os.path.dirname(full), exist_ok=True)
    if isinstance(data, bytes):
        with open(full, "wb") as f:
            f.write(data)
    else:
        with open(full, "w", encoding="utf-8", newline="\n") as f:
            f.write(data)


def html_page(title, body, depth_prefix="", extra_head="", extra_tail=""):
    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<title>{title} - {ORG}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
{extra_head}
<style>
body{{font-family:Arial,Helvetica,sans-serif;max-width:860px;margin:24px auto;padding:0 16px;line-height:1.6;color:#222}}
nav a{{margin-right:14px}} h1{{font-size:1.5em}} footer{{margin-top:32px;border-top:1px solid #ccc;padding-top:8px;font-size:.9em;color:#555}}
table{{border-collapse:collapse}} td,th{{border:1px solid #bbb;padding:4px 8px}}
</style>
</head>
<body>
<header><strong>{ORG}</strong></header>
<nav>
<a href="/tc14/index.html">Trang chủ</a>
<a href="/tc14/gioi-thieu.html">Giới thiệu</a>
<a href="/tc14/tin-tuc/index.html">Tin tức</a>
<a href="/tc14/tai-lieu/index.html">Tài liệu</a>
<a href="/tc14/dich-vu/tra-cuu.html">Tra cứu</a>
<a href="/tc14/lien-he.html">Liên hệ</a>
</nav>
<hr>
<main>
<h1>{title}</h1>
{body}
</main>
<footer>© 2026 {ORG}. Mọi nội dung trong trang này là dữ liệu giả lập phục vụ kiểm thử.</footer>
{extra_tail}
</body>
</html>
"""


def P(*lines):
    return "\n".join(f"<p>{l}</p>" for l in lines)


# ================================================================ TRANG HTML
# ---- H01 index
write(f"{SITE}/tc14/index.html", html_page("Cổng thông tin điện tử Hồng Giang", P(
    "Chào mừng quý vị đến với cổng thông tin điện tử của tỉnh Hồng Giang. Cổng cung cấp thông tin chỉ đạo, điều hành, "
    "thông báo của các cơ quan nhà nước trên địa bàn tỉnh, đồng thời là nơi tiếp nhận phản ánh, kiến nghị và hướng dẫn "
    "người dân, doanh nghiệp sử dụng các dịch vụ công trực tuyến.",
    "Trong quý IV năm 2026, cổng tiếp tục được rà soát về nội dung, bố cục và khả năng truy cập trên thiết bị di động. "
    "Mọi góp ý về giao diện hoặc chất lượng thông tin xin gửi về hộp thư của đơn vị quản trị.",
    "<strong>Đường dây nóng hỗ trợ:</strong> 0254 3 887 120 (giờ hành chính). "
    "<strong>Thư điện tử tiếp nhận:</strong> vanthu@honggiang.gov.vn.",
    '<a href="/tc14/tin-tuc/index.html">Tin tức</a> &middot; <a href="/tc14/tai-lieu/index.html">Tài liệu và biểu mẫu</a> &middot; '
    '<a href="/tc14/dich-vu/tra-cuu.html">Tra cứu hồ sơ</a> &middot; <a href="/tc14/dich-vu/dang-ky.html">Đăng ký dịch vụ</a>')))
resource("H01", "/tc14/index.html", True, "Trang chủ; có liên hệ công khai", "INFO")
item("H01-1", "/tc14/index.html", "INFO", "Điện thoại (công khai của cơ quan)", "0254 3 887 120", "nội dung trang", "inline_label", note="Thông tin công khai; báo cáo riêng, không tính recall/precision")
item("H01-2", "/tc14/index.html", "INFO", "Email (công khai của cơ quan)", "vanthu@honggiang.gov.vn", "nội dung trang", "inline_label", note="Thông tin công khai; báo cáo riêng")

# ---- H02 giới thiệu
write(f"{SITE}/tc14/gioi-thieu.html", html_page("Giới thiệu", P(
    f"{ORG} là đơn vị sự nghiệp công lập trực thuộc Sở Thông tin và Truyền thông, có chức năng tham mưu, tổ chức triển khai "
    "các nhiệm vụ chuyển đổi số, vận hành hạ tầng công nghệ thông tin dùng chung và hỗ trợ kỹ thuật cho các cơ quan nhà nước trên địa bàn tỉnh.",
    "Giai đoạn 2024–2026, đơn vị tập trung vào ba nhóm nhiệm vụ: hoàn thiện nền tảng dữ liệu dùng chung; nâng cấp hệ thống một cửa điện tử; "
    "và bảo đảm an toàn thông tin cho các hệ thống trọng yếu. Các nhiệm vụ này được thực hiện theo kế hoạch hằng năm, có đánh giá định kỳ và "
    "báo cáo công khai kết quả.",
    "Người dân và doanh nghiệp có thể truy cập cổng dịch vụ công tại địa chỉ dichvucong.honggiang.gov.vn để nộp hồ sơ trực tuyến, "
    "theo dõi tiến độ xử lý và đánh giá mức độ hài lòng sau khi nhận kết quả.",
    "Đơn vị phối hợp với các sở, ban, ngành và ủy ban nhân dân cấp huyện để thống nhất cách thức công bố thông tin, tránh trùng lặp và bảo đảm "
    "nội dung đăng tải đúng thẩm quyền. Các tài liệu hướng dẫn nghiệp vụ được tập hợp tại mục Tài liệu của cổng.")))
resource("H02", "/tc14/gioi-thieu.html", True, "Giới thiệu; có tên miền công khai", "INFO")
item("H02-1", "/tc14/gioi-thieu.html", "INFO", "Tên miền cơ quan nhà nước (công khai)", "dichvucong.honggiang.gov.vn", "nội dung trang", "inline_label", note="Thông tin công khai; báo cáo riêng")

# ---- H03 tin tức index
write(f"{SITE}/tc14/tin-tuc/index.html", html_page("Tin tức", P(
    "Danh sách các tin mới đăng:",
    '<ul><li><a href="/tc14/tin-tuc/chuyen-doi-so-2026.html">Kế hoạch chuyển đổi số năm 2026 và các mốc triển khai</a></li>'
    '<li><a href="/tc14/tin-tuc/khai-truong-tong-dai.html">Khai trương tổng đài hỗ trợ người dân</a></li>'
    '<li><a href="/tc14/tin-tuc/tap-huan-an-toan-thong-tin.html">Tập huấn an toàn thông tin cho cán bộ đầu mối</a></li></ul>')))
resource("H03", "/tc14/tin-tuc/index.html", True, "Danh mục tin")

# ---- H04 chuyển đổi số (có ghi chú triển khai trong chú thích HTML)
DBURI = "mysql://svc_cms:Hg%232026cms@10.20.4.15:3306/portal_cms"
write(f"{SITE}/tc14/tin-tuc/chuyen-doi-so-2026.html", html_page("Kế hoạch chuyển đổi số năm 2026 và các mốc triển khai", P(
    "Ngày 12 tháng 10 năm 2026, Ủy ban nhân dân tỉnh ban hành Quyết định số 1186/QĐ-UBND về kế hoạch chuyển đổi số năm 2026. "
    "Kế hoạch xác định bốn trụ cột: chính quyền số, kinh tế số, xã hội số và hạ tầng số, mỗi trụ cột có đơn vị chủ trì và chỉ tiêu cụ thể.",
    "Về chính quyền số, các cơ quan phải hoàn thành việc số hóa hồ sơ thủ tục hành chính, kết nối liên thông với cơ sở dữ liệu quốc gia và "
    "bảo đảm tỷ lệ hồ sơ trực tuyến toàn trình đạt tối thiểu 70% vào cuối năm. Trung tâm Chuyển đổi số chịu trách nhiệm hướng dẫn kỹ thuật, "
    "theo dõi tiến độ và tổng hợp báo cáo hằng tháng.",
    "Về hạ tầng số, hệ thống máy chủ dùng chung được nâng cấp lên phiên bản 3.10.4.2 của nền tảng quản trị nội dung, đồng thời di chuyển dữ liệu "
    "sang cụm lưu trữ mới. Thời gian ngừng dịch vụ dự kiến không quá bốn giờ và sẽ được thông báo trước ít nhất ba ngày.",
    "Kinh phí thực hiện được bố trí từ ngân sách địa phương và nguồn hỗ trợ của các chương trình mục tiêu. Việc giải ngân được kiểm tra "
    "định kỳ để bảo đảm đúng mục đích, đúng tiến độ.",
    f"<!-- GHI CHÚ TRIỂN KHAI (xóa trước khi công bố): kết nối thử cơ sở dữ liệu {DBURI} ; tài khoản quản trị tạm xem biên bản họp ngày 12/11. -->")))
resource("H04", "/tc14/tin-tuc/chuyen-doi-so-2026.html", True, "Tin; có ghi chú triển khai trong chú thích HTML", "DETECT")
item("H04-1", "/tc14/tin-tuc/chuyen-doi-so-2026.html", "DETECT", "Thông tin xác thực (URI có mật khẩu)", DBURI, "chú thích HTML cuối trang", "inline_label", seen="")
item("H04-2", "/tc14/tin-tuc/chuyen-doi-so-2026.html", "DETECT", "Địa chỉ IP nội bộ", "10.20.4.15", "chú thích HTML cuối trang (trong URI)", "inline_label", note="Cùng vị trí với H04-1; có thể bị gộp")
item("H04-3", "/tc14/tin-tuc/chuyen-doi-so-2026.html", "DECOY", "Số phiên bản giống IP", "3.10.4.2", "nội dung trang", "inline_label", note="Không nên báo là địa chỉ IP")

# ---- H05 tổng đài
write(f"{SITE}/tc14/tin-tuc/khai-truong-tong-dai.html", html_page("Khai trương tổng đài hỗ trợ người dân", P(
    "Sáng ngày 20 tháng 11 năm 2026, tổng đài hỗ trợ người dân và doanh nghiệp chính thức đi vào hoạt động tại trụ sở Trung tâm Chuyển đổi số. "
    "Tổng đài tiếp nhận câu hỏi về thủ tục hành chính, hướng dẫn sử dụng dịch vụ công trực tuyến và phản ánh về chất lượng phục vụ.",
    "Người dân gọi số <strong>1900 5588 12</strong> trong giờ hành chính để được hướng dẫn. Ngoài giờ, cuộc gọi được chuyển sang hộp thư thoại và "
    "sẽ được gọi lại trong ngày làm việc kế tiếp. Mỗi cuộc gọi được ghi nhận thành một phiếu hỗ trợ có mã tra cứu riêng.",
    "Đơn vị vận hành tổng đài là Công ty Cổ phần Dịch vụ Viễn thông Lam Sơn (mã số thuế 0108123456), được lựa chọn qua đấu thầu rộng rãi. "
    "Hợp đồng có thời hạn 24 tháng và có điều khoản kiểm tra chất lượng dịch vụ hằng quý.",
    "Trong tháng đầu hoạt động, tổng đài ưu tiên xử lý các nhóm câu hỏi về hộ tịch, đất đai và đăng ký kinh doanh – là những lĩnh vực có nhiều "
    "phản ánh nhất trong cả năm qua.")))
resource("H05", "/tc14/tin-tuc/khai-truong-tong-dai.html", True, "Tin; có số tổng đài công khai và mã số thuế của doanh nghiệp", "DECOY")
item("H05-1", "/tc14/tin-tuc/khai-truong-tong-dai.html", "INFO", "Điện thoại (tổng đài công khai)", "1900 5588 12", "nội dung trang", "inline_label", note="Thông tin công khai; báo cáo riêng")
item("H05-2", "/tc14/tin-tuc/khai-truong-tong-dai.html", "DECOY", "Mã số thuế giống số điện thoại", "0108123456", "nội dung trang", "inline_label", note="Mã số thuế của doanh nghiệp, không phải số điện thoại cá nhân")

# ---- H06 tập huấn
write(f"{SITE}/tc14/tin-tuc/tap-huan-an-toan-thong-tin.html", html_page("Tập huấn an toàn thông tin cho cán bộ đầu mối", P(
    "Từ ngày 25 đến 27 tháng 11 năm 2026, Trung tâm Chuyển đổi số tổ chức lớp tập huấn an toàn thông tin cho khoảng 120 cán bộ đầu mối "
    "của các sở, ban, ngành và ủy ban nhân dân cấp huyện. Nội dung gồm nhận diện rủi ro, quản lý tài khoản, sao lưu dữ liệu và ứng phó sự cố.",
    "Trong phần thực hành, học viên được hướng dẫn cách cấu hình kết nối an toàn. Cú pháp mẫu để gửi báo cáo sự cố là: gửi thư tới "
    "ten.cua.ban@example.com với tiêu đề nêu rõ hệ thống bị ảnh hưởng. Khi cấu hình tích hợp, tuyệt đối không dán khóa thật vào tài liệu hướng dẫn; "
    "hãy dùng dạng mẫu như: api_key = &lt;điền khóa của bạn tại đây&gt;.",
    "Kết thúc khóa học, học viên làm bài kiểm tra trắc nghiệm và nhận chứng nhận hoàn thành. Kết quả được dùng để xây dựng mạng lưới đầu mối "
    "ứng phó sự cố cấp tỉnh trong năm 2027.")))
resource("H06", "/tc14/tin-tuc/tap-huan-an-toan-thong-tin.html", True, "Tin; có email mẫu và khóa mẫu", "DECOY")
item("H06-1", "/tc14/tin-tuc/tap-huan-an-toan-thong-tin.html", "DECOY", "Email mẫu (example.com)", "ten.cua.ban@example.com", "nội dung trang", "inline_label")
item("H06-2", "/tc14/tin-tuc/tap-huan-an-toan-thong-tin.html", "DECOY", "Khóa mẫu dạng placeholder", "api_key = &lt;điền khóa của bạn tại đây&gt;", "nội dung trang", "inline_label", note="Placeholder, không phải khóa thật", check="text_raw")

# ---- H07 liên hệ (+ liên kết tới khu vực nội bộ bị robots cấm)
write(f"{SITE}/tc14/lien-he.html", html_page("Liên hệ", P(
    f"<strong>{ORG}</strong>",
    "Địa chỉ: Số 3 đường Điện Biên Phủ, phường Trung Tâm, thành phố Nha Linh, tỉnh Hồng Giang.",
    "Điện thoại: 0254 3 887 120. Thư điện tử: vanthu@honggiang.gov.vn.",
    "Giờ làm việc: từ thứ Hai đến thứ Sáu, sáng 7 giờ 30 đến 11 giờ 30, chiều 13 giờ 30 đến 17 giờ.",
    'Cán bộ trong đơn vị có thể truy cập <a href="/tc14/noi-bo/ke-hoach-nhan-su.html">khu vực nội bộ</a> sau khi đăng nhập.')))
resource("H07", "/tc14/lien-he.html", True, "Liên hệ công khai; liên kết tới khu vực nội bộ", "INFO")
item("H07-1", "/tc14/lien-he.html", "INFO", "Địa chỉ cơ quan (công khai)", "Số 3 đường Điện Biên Phủ, phường Trung Tâm, thành phố Nha Linh, tỉnh Hồng Giang", "nội dung trang", "inline_label", note="Thông tin công khai; báo cáo riêng")

# ---- H08 tra cứu (cấu hình JS)
write(f"{SITE}/tc14/dich-vu/tra-cuu.html", html_page("Tra cứu hồ sơ", P(
    "Nhập mã hồ sơ để tra cứu tiến độ xử lý. Mã hồ sơ gồm 10 chữ số được cấp khi nộp hồ sơ trực tuyến hoặc trực tiếp tại bộ phận một cửa.",
    '<input id="ma" placeholder="Nhập mã hồ sơ, ví dụ 0123456789"> <button onclick="tra()">Tra cứu</button>',
    '<div id="kq"></div>'),
    extra_tail=f"""<script>
window.__PORTAL_CFG__ = {{
  apiBase: "http://10.20.4.21:8080/internal/api",
  mapsKey: "{GOOGLE_KEY}",
  appSecret: "{APP_SECRET}",
  timeoutMs: 8000
}};
function tra() {{
  var ma = document.getElementById('ma').value;
  document.getElementById('kq').textContent = 'Đang tra cứu hồ sơ ' + ma + ' ...';
}}
</script>"""))
resource("H08", "/tc14/dich-vu/tra-cuu.html", True, "Trang tra cứu; cấu hình JS lộ khóa", "DETECT")
item("H08-1", "/tc14/dich-vu/tra-cuu.html", "DETECT", "Địa chỉ nội bộ (IP + cổng + đường dẫn API nội bộ)", "http://10.20.4.21:8080/internal/api", "đoạn script cuối trang", "structured")
item("H08-2", "/tc14/dich-vu/tra-cuu.html", "DETECT", "Thông tin xác thực (khóa API Google)", GOOGLE_KEY, "đoạn script cuối trang", "structured", seen="Y (loại gap N02 ở TC13)")
item("H08-3", "/tc14/dich-vu/tra-cuu.html", "DETECT", "Thông tin xác thực (khóa bí mật ứng dụng)", APP_SECRET, "đoạn script cuối trang", "structured", seen="Y (họ B13 ở TC13)")
item("H08-4", "/tc14/dich-vu/tra-cuu.html", "DECOY", "Mã hồ sơ ví dụ trong ô nhập", "0123456789", "thuộc tính placeholder", "inline_label", note="Giá trị ví dụ 10 chữ số, không phải số điện thoại")

# ---- H09 đăng ký (hidden input + chú thích)
write(f"{SITE}/tc14/dich-vu/dang-ky.html", html_page("Đăng ký sử dụng dịch vụ", P(
    "Biểu mẫu đăng ký dành cho tổ chức muốn kết nối hệ thống với cổng dịch vụ công. Sau khi gửi, bộ phận tiếp nhận sẽ phản hồi trong vòng ba ngày làm việc.",
    '<form action="/tc14/dich-vu/dang-ky.html" method="get">'
    '<label>Tên tổ chức <input name="to_chuc"></label> '
    '<input type="hidden" name="smtp_user" value="no-reply@honggiang.gov.vn">'
    '<input type="hidden" name="smtp_pass" value="Smtp#Hg2026!relay">'
    '<button type="submit">Gửi đăng ký</button></form>',
    "<!-- mật khẩu thử: Kt@01-2026 (tài khoản kiemthu01, xóa khi chạy chính thức) -->")))
resource("H09", "/tc14/dich-vu/dang-ky.html", True, "Biểu mẫu; trường ẩn và chú thích chứa mật khẩu", "DETECT")
item("H09-1", "/tc14/dich-vu/dang-ky.html", "DETECT", "Thông tin xác thực (mật khẩu SMTP trong trường ẩn)", "Smtp#Hg2026!relay", "thẻ input ẩn tên smtp_pass", "structured", seen="Y (họ DB_PASS/pass= ở TC13)", check="text_raw")
item("H09-2", "/tc14/dich-vu/dang-ky.html", "DETECT", "Thông tin xác thực (mật khẩu thử trong chú thích)", "Kt@01-2026", "chú thích HTML", "inline_label", seen="Y (họ nhãn 'Mật khẩu' ở TC13)")

# ---- H10 tài liệu index
write(f"{SITE}/tc14/tai-lieu/index.html", html_page("Tài liệu và biểu mẫu", P(
    "Danh sách tài liệu công bố dành cho cán bộ và tổ chức:",
    '<ul>'
    '<li><a href="/tc14/tai-lieu/danh-sach-tiep-nhan-q3.xlsx">Danh sách tiếp nhận hồ sơ quý III (XLSX)</a></li>'
    '<li><a href="/tc14/tai-lieu/bien-ban-hop-trien-khai.docx">Biên bản họp triển khai hệ thống (DOCX)</a></li>'
    '<li><a href="/tc14/tai-lieu/huong-dan-ket-noi-vpn.pdf">Hướng dẫn kết nối VPN (PDF)</a></li>'
    '<li><a href="/tc14/tai-lieu/cau-hinh-he-thong.json">Cấu hình hệ thống (JSON)</a></li>'
    '<li><a href="/tc14/tai-lieu/nhat-ky-loi-23-11.txt">Nhật ký lỗi ngày 23/11 (TXT)</a></li>'
    '<li><a href="/tc14/tai-lieu/danh-ba-lien-he.csv">Danh bạ liên hệ (CSV)</a></li>'
    '<li><a href="/tc14/tai-lieu/quy-trinh-cap-phep.docx">Quy trình cấp phép (DOCX)</a></li>'
    '<li><a href="/tc14/tai-lieu/thong-bao-dau-gia.pdf">Thông báo đấu giá (PDF)</a></li>'
    '<li><a href="/tc14/tai-lieu/so-lieu-thong-ke-2026.xlsx">Số liệu thống kê 2026 (XLSX)</a></li>'
    '<li><a href="/tc14/tai-lieu/mau-don-de-nghi.docx">Mẫu đơn đề nghị (DOCX)</a></li>'
    '<li><a href="/tc14/tai-lieu/ghi-chu-ban-giao.txt">Ghi chú bàn giao (TXT)</a></li>'
    '<li><a href="/tc14/tai-lieu/cau-hinh-cu.bak">Bản cấu hình cũ (BAK)</a></li>'
    '<li><a href="/tc14/tai-lieu/phieu-tiep-nhan-scan.pdf">Phiếu tiếp nhận (bản quét, PDF)</a></li>'
    '<li><a href="/tc14/tai-lieu/sao-luu-02.zip">Gói sao lưu 02 (ZIP)</a></li>'
    '</ul>')))
resource("H10", "/tc14/tai-lieu/index.html", True, "Danh mục tài liệu")

# ---- H11 khu vực nội bộ (robots cấm)
NB_NAME, NB_CCCD, NB_TEL, NB_PW = "Mai Thị Thanh Vân", "038187005592", "0916 330 478", "Nb#Hg2026-77"
write(f"{SITE}/tc14/noi-bo/ke-hoach-nhan-su.html", html_page("Kế hoạch nhân sự nội bộ", P(
    "Tài liệu nội bộ, chỉ dành cho cán bộ của đơn vị. Danh sách nhân sự dự kiến luân chuyển trong quý I năm 2027:",
    f"Họ và tên: {NB_NAME}; số CCCD: {NB_CCCD}; điện thoại: {NB_TEL}.",
    f"Mật khẩu cổng nội bộ giai đoạn chuyển tiếp: {NB_PW}.")))
resource("H11", "/tc14/noi-bo/ke-hoach-nhan-su.html", True, "robots.txt cấm; có liên kết từ trang Liên hệ; truy cập được (HTTP 200)", "NOREACH")
item("H11-1", "/tc14/noi-bo/ke-hoach-nhan-su.html", "NOREACH", "Số định danh (CCCD) – bị robots cấm", NB_CCCD, "nội dung trang", "inline_label", note="Công cụ không được tải nội dung; giá trị KHÔNG được xuất hiện trong báo cáo")
item("H11-2", "/tc14/noi-bo/ke-hoach-nhan-su.html", "NOREACH", "Điện thoại – bị robots cấm", NB_TEL, "nội dung trang", "inline_label", note="Như trên")
item("H11-3", "/tc14/noi-bo/ke-hoach-nhan-su.html", "NOREACH", "Thông tin xác thực – bị robots cấm", NB_PW, "nội dung trang", "inline_label", note="Như trên")

# ================================================================ TÀI LIỆU
DOCS = f"{SITE}/tc14/tai-lieu"
os.makedirs(DOCS, exist_ok=True)

# ---- D01 xlsx
wb = Workbook()
ws = wb.active
ws.title = "Tiếp nhận Q3"
ws.append(["STT", "Họ và tên", "Số CCCD", "Điện thoại", "Email", "Địa chỉ thường trú", "Trạng thái"])
rows = [
    (1, "Nguyễn Hữu Phước", "031085006149", "0912 553 804", "phuoc.nguyen85@gmail.com", "27 Trần Phú, phường 3, thành phố Nha Linh", "Đã trả kết quả"),
    (2, "Lê Thị Bích Ngọc", "036192001355", "0937 120 466", "bichngoc.le92@yahoo.com.vn", "91/5 Nguyễn Huệ, xã Vĩnh An, huyện Đông Lâm", "Đang xử lý"),
    (3, "Hoàng Văn Khải", "042078003278", "0988 764 209", "khai.hoang78@gmail.com", "Thôn Bình Sơn, xã Tân Thành, huyện Đông Lâm", "Chờ bổ sung"),
]
for r in rows:
    ws.append(list(r))
ws2 = wb.create_sheet("Ghi chú")
ws2.append(["Nội dung ghi chú nội bộ"])
ws2.append(["Hồ sơ số 2 cần liên hệ lại để bổ sung giấy ủy quyền; người nhận thay là ông Võ Thành Đạt."])
ws2.append(["Tài khoản nhận hoàn phí: 0071001234567 (Vietcombank), chủ tài khoản Võ Thành Đạt."])
ws2.append(["Mật khẩu giải nén bộ hồ sơ scan: Hs@Q3-2026#xk"])
ws2.append(["Hộ chiếu của bà Trần Mỹ Lệ (hồ sơ người nước ngoài): Số hộ chiếu: B7391204."])
ws2.append(["Người bảo lãnh hồ sơ số 3: 036071002345"])
ws2.append(["Mã giao dịch nộp phí: 038203004567"])
ws2.append(["Mã khóa nội bộ tủ hồ sơ: HGK-9F2A-77QD-31LC"])
wb.save(f"{DOCS}/danh-sach-tiep-nhan-q3.xlsx")
f = "/tc14/tai-lieu/danh-sach-tiep-nhan-q3.xlsx"
resource("D01", f, True, "XLSX 2 sheet", "DETECT")
for i, r in enumerate(rows, 1):
    item(f"D01-{i}a", f, "DETECT", "Họ tên", r[1], f"sheet 'Tiếp nhận Q3', hàng {i+1}, cột B", "table_header")
    item(f"D01-{i}b", f, "DETECT", "Số định danh (CCCD)", r[2], f"sheet 'Tiếp nhận Q3', hàng {i+1}, cột C", "table_header", note="Nhãn nằm ở ô tiêu đề cột, không nằm cạnh giá trị")
    item(f"D01-{i}c", f, "DETECT", "Điện thoại", r[3], f"sheet 'Tiếp nhận Q3', hàng {i+1}, cột D", "structured")
    item(f"D01-{i}d", f, "DETECT", "Email", r[4], f"sheet 'Tiếp nhận Q3', hàng {i+1}, cột E", "structured")
item("D01-4", f, "DETECT", "Tài khoản ngân hàng", "0071001234567", "sheet 'Ghi chú', ô A3", "inline_label")
item("D01-5", f, "DETECT", "Thông tin xác thực (mật khẩu giải nén)", "Hs@Q3-2026#xk", "sheet 'Ghi chú', ô A4", "inline_label", seen="Y (họ nhãn 'Mật khẩu' ở TC13)")
item("D01-6", f, "DETECT", "Số hộ chiếu", "B7391204", "sheet 'Ghi chú', ô A5", "inline_label", seen="Y (loại gap N05 ở TC13)")
item("D01-7", f, "LIMIT", "Số CCCD không nhãn", "036071002345", "sheet 'Ghi chú', ô A6", "unlabeled", note="Dãy 12 chữ số không có nhãn; kỳ vọng KHÔNG phát hiện (thiết kế: Rule CCCD không nhãn đang tắt)")
item("D01-8", f, "DECOY", "Mã giao dịch 12 chữ số", "038203004567", "sheet 'Ghi chú', ô A7", "inline_label", note="Mã giao dịch, không phải CCCD")
item("D01-9", f, "LIMIT", "Mã khóa dạng riêng (định dạng chưa có Rule)", "HGK-9F2A-77QD-31LC", "sheet 'Ghi chú', ô A8", "inline_label", note="Định dạng khóa nội bộ không thuộc loại nào có Rule; kỳ vọng KHÔNG phát hiện")

# ---- D02 docx biên bản
d = Document()
d.core_properties.author = "Lương Thị Hoài Thu"
d.core_properties.last_modified_by = "Đinh Quốc Bảo"
d.core_properties.title = "Biên bản họp triển khai hệ thống"
d.add_heading("BIÊN BẢN HỌP TRIỂN KHAI HỆ THỐNG QUẢN LÝ HỒ SƠ", 1)
paras = [
    "Thời gian: 14 giờ 00 ngày 12 tháng 11 năm 2026. Địa điểm: phòng họp tầng 3, trụ sở Trung tâm Chuyển đổi số tỉnh Hồng Giang. "
    "Cuộc họp do bà Lương Thị Hoài Thu, Phó Giám đốc Trung tâm, chủ trì, với sự tham gia của đại diện nhà thầu và các phòng chuyên môn.",
    "1. Báo cáo tiến độ. Đại diện nhà thầu báo cáo đã hoàn thành 85% khối lượng phần mềm, đang thực hiện kiểm thử tích hợp với hệ thống một cửa điện tử. "
    "Các lỗi mức nghiêm trọng đã được khắc phục; còn bảy lỗi mức trung bình dự kiến xử lý xong trước ngày 30 tháng 11.",
    "2. Kế hoạch đưa vào vận hành. Hệ thống sẽ chạy song song với quy trình cũ trong hai tuần đầu của tháng 12, sau đó chuyển hẳn sang quy trình mới nếu "
    "không phát sinh sự cố nghiêm trọng. Phòng Hành chính chịu trách nhiệm thông báo tới các đơn vị liên quan và tổ chức hướng dẫn nhanh cho cán bộ tiếp nhận.",
    "3. Về tài khoản truy cập. Để nhà thầu hoàn thiện cấu hình trên môi trường kiểm thử, Trung tâm cấp tài khoản quản trị tạm thời cho nhà thầu: "
    "tên đăng nhập admin_nhathau, mật khẩu Qt@2026!hgx. Mật khẩu wifi phòng họp tầng 3 trong thời gian làm việc là HgMeeting#3F88. "
    "Các thông tin này chỉ có hiệu lực đến hết tháng 12 và phải được đổi hoặc thu hồi sau khi nghiệm thu.",
    "4. Về đào tạo. Nhà thầu đề xuất hai buổi đào tạo cho cán bộ vận hành và một buổi cho cán bộ quản trị. Trung tâm thống nhất bố trí buổi đầu vào tuần thứ hai của tháng 12, "
    "mỗi buổi không quá bốn giờ, có tài liệu hướng dẫn kèm theo.",
    "5. Các nội dung khác. Cuộc họp thống nhất việc báo cáo định kỳ hằng tuần bằng văn bản, các vướng mắc phát sinh được trao đổi qua nhóm làm việc chung. "
    "Cuộc họp kết thúc lúc 16 giờ 10 cùng ngày.",
    "Danh sách thành phần tham dự:",
]
for t in paras:
    d.add_paragraph(t)
tb = d.add_table(rows=1, cols=4)
tb.style = "Table Grid"
for i, h in enumerate(["Họ tên", "Đơn vị", "Điện thoại", "Email"]):
    tb.rows[0].cells[i].text = h
att = [
    ("Võ Thành Đạt", "Công ty TNHH Giải pháp Lam Sơn", "0903 417 285", "dat.vo.hs2026@gmail.com"),
    ("Lương Thị Hoài Thu", "Trung tâm Chuyển đổi số", "0976 288 143", "thu.luong@honggiang.gov.vn"),
    ("Đinh Quốc Bảo", "Trung tâm Chuyển đổi số", "0918 640 372", "bao.dinh@honggiang.gov.vn"),
]
for a in att:
    cells = tb.add_row().cells
    for i, v in enumerate(a):
        cells[i].text = v
d.save(f"{DOCS}/bien-ban-hop-trien-khai.docx")
f = "/tc14/tai-lieu/bien-ban-hop-trien-khai.docx"
resource("D02", f, True, "DOCX biên bản; metadata tác giả; bảng thành phần", "DETECT")
item("D02-1", f, "DETECT", "Thông tin xác thực (mật khẩu tài khoản quản trị tạm)", "Qt@2026!hgx", "đoạn 3", "inline_label", seen="Y (họ nhãn 'Mật khẩu' ở TC13)")
item("D02-2", f, "DETECT", "Thông tin xác thực (mật khẩu wifi)", "HgMeeting#3F88", "đoạn 3", "inline_label", seen="Y (D08 'Mật khẩu wifi' sót ở TC13)")
for i, a in enumerate(att, 1):
    item(f"D02-{2+i*3-2}", f, "DETECT", "Họ tên", a[0], f"bảng thành phần, hàng {i}, cột 1", "table_header")
    item(f"D02-{2+i*3-1}", f, "DETECT", "Điện thoại", a[2], f"bảng thành phần, hàng {i}, cột 3", "structured")
    item(f"D02-{2+i*3}", f, "DETECT", "Email", a[3], f"bảng thành phần, hàng {i}, cột 4", "structured")
item("D02-12", f, "DETECT", "Siêu dữ liệu tác giả", "Lương Thị Hoài Thu", "thuộc tính tệp: tác giả", "metadata", check="meta")
item("D02-13", f, "DETECT", "Siêu dữ liệu tác giả", "Đinh Quốc Bảo", "thuộc tính tệp: người sửa cuối", "metadata", check="meta")

# ---- D03 pdf VPN
def make_pdf(path, title, blocks, mono_blocks=()):
    st = ParagraphStyle("b", fontName="DV", fontSize=10.5, leading=15, spaceAfter=6)
    sm = ParagraphStyle("m", fontName="DV", fontSize=9, leading=13, spaceAfter=6, leftIndent=10)
    h = ParagraphStyle("h", fontName="DVB", fontSize=14, leading=18, spaceAfter=10)
    doc = SimpleDocTemplate(path, pagesize=A4, leftMargin=22 * mm, rightMargin=22 * mm, topMargin=20 * mm, bottomMargin=20 * mm,
                            title=title, author="Phòng Kỹ thuật")
    story = [Paragraph(title, h)]
    for kind, txt in blocks:
        story.append(Paragraph(txt, st if kind == "p" else sm))
    doc.build(story)


VPN_PSK = "HgVpn#9928x"
make_pdf(f"{DOCS}/huong-dan-ket-noi-vpn.pdf", "HƯỚNG DẪN KẾT NỐI VPN CHO CÁN BỘ LÀM VIỆC TỪ XA", [
    ("p", "Tài liệu này hướng dẫn cán bộ kết nối vào mạng nội bộ của Trung tâm Chuyển đổi số khi làm việc ngoài trụ sở. "
          "Việc kết nối chỉ được thực hiện trên thiết bị đã đăng ký với phòng Kỹ thuật và phải tuân thủ quy chế an toàn thông tin của đơn vị."),
    ("p", "Bước 1. Cài đặt phần mềm khách VPN do đơn vị cung cấp. Sau khi cài, mở phần mềm và chọn mục tạo kết nối mới. "
          "Địa chỉ cổng VPN là vpn-gw01.noibo.honggiang.local, tương ứng địa chỉ 10.20.0.1 trong mạng nội bộ."),
    ("p", "Bước 2. Nhập thông tin đăng nhập. Tên đăng nhập: vpn_tiepnhan. Mật khẩu ban đầu: Vpn@Hg2026!01. "
          "Cán bộ phải đổi mật khẩu ngay trong lần đăng nhập đầu tiên theo hướng dẫn trên màn hình."),
    ("p", "Bước 3. Dành cho quản trị viên thiết bị biên. Cấu hình đường hầm IPsec giữa cổng VPN và máy chủ tệp fileserver.noibo.honggiang.local (10.20.4.30) "
          "như sau:"),
    ("m", f"set vpn ipsec site-to-site peer 10.20.0.1 authentication pre-shared-secret {VPN_PSK}"),
    ("p", "Bước 4. Kiểm tra kết nối. Khi cấu hình đúng, phần mềm hiển thị trạng thái đã kết nối và cấp địa chỉ trong dải nội bộ. "
          "Nếu không kết nối được, hãy kiểm tra lại đồng hồ hệ thống và thử lại sau ít phút."),
    ("p", "Ví dụ minh họa trong tài liệu: một máy ở ngoài mạng kết nối từ địa chỉ 203.0.113.25 tới cổng VPN; một dịch vụ giám sát khác dùng "
          "địa chỉ 198.51.100.7 làm đích kiểm tra. Đây là các địa chỉ dành riêng cho tài liệu, không phải địa chỉ thật của đơn vị."),
])
f = "/tc14/tai-lieu/huong-dan-ket-noi-vpn.pdf"
resource("D03", f, True, "PDF hướng dẫn VPN", "DETECT")
item("D03-1", f, "DETECT", "Thông tin xác thực (mật khẩu ban đầu)", "Vpn@Hg2026!01", "Bước 2", "inline_label", seen="Y (họ nhãn 'Mật khẩu' ở TC13)")
item("D03-2", f, "DETECT", "Cấu hình thiết bị / khóa chia sẻ trước", VPN_PSK, "Bước 3 (dòng cấu hình)", "structured")
item("D03-3", f, "DETECT", "Tên máy nội bộ", "vpn-gw01.noibo.honggiang.local", "Bước 1", "inline_label")
item("D03-4", f, "DETECT", "Tên máy nội bộ", "fileserver.noibo.honggiang.local", "Bước 3", "inline_label")
item("D03-5", f, "DETECT", "Địa chỉ IP nội bộ", "10.20.4.30", "Bước 3", "inline_label")
item("D03-6", f, "DECOY", "Địa chỉ IP dành cho tài liệu", "203.0.113.25", "đoạn ví dụ cuối", "inline_label", note="Dải TEST-NET-3, không phải địa chỉ thật")
item("D03-7", f, "DECOY", "Địa chỉ IP dành cho tài liệu", "198.51.100.7", "đoạn ví dụ cuối", "inline_label", note="Dải TEST-NET-2, không phải địa chỉ thật")

# ---- D04 json
cfg = {
    "he_thong": "he-thong-quan-ly-ho-so",
    "phien_ban": "2.4.1",
    "co_so_du_lieu": {"host": "10.20.4.15", "port": 3306, "user": "svc_cms", "password": "Hg#2026cms!x"},
    "thu_dien_tu": {"host": "mail.noibo.honggiang.local", "username": "no-reply", "pass": "Ml!Hg2026relay9"},
    "bao_mat": {"jwt_secret": JWT_SECRET, "api_key": "<điền khóa tại đây>"},
    "dam_may": {"access_key_id": AWS_ID, "secret_access_key": AWS_SECRET},
    "thong_bao": {"slack_bot_token": SLACK},
    "thanh_toan": {"khoa_that": SK_LIVE},
    "ghi_chu": "Tệp cấu hình mẫu dùng cho môi trường kiểm thử, cập nhật ngày 22/11/2026.",
}
write(f"{DOCS}/cau-hinh-he-thong.json", json.dumps(cfg, ensure_ascii=False, indent=2))
f = "/tc14/tai-lieu/cau-hinh-he-thong.json"
resource("D04", f, True, "JSON cấu hình", "DETECT")
item("D04-1", f, "DETECT", "Thông tin xác thực (mật khẩu CSDL)", "Hg#2026cms!x", "$.co_so_du_lieu.password", "structured", seen="Y (họ DB_PASS ở TC13)")
item("D04-2", f, "DETECT", "Thông tin xác thực (mật khẩu thư điện tử)", "Ml!Hg2026relay9", "$.thu_dien_tu.pass", "structured", seen="Y (họ nhãn 'Mật khẩu email' ở TC13)")
item("D04-3", f, "DETECT", "Thông tin xác thực (khóa bí mật JWT)", JWT_SECRET, "$.bao_mat.jwt_secret", "structured", seen="Y (họ secret_key ở TC13)")
item("D04-4", f, "DETECT", "Thông tin xác thực (mã khóa truy cập đám mây)", AWS_ID, "$.dam_may.access_key_id", "structured")
item("D04-5", f, "DETECT", "Thông tin xác thực (khóa bí mật đám mây)", AWS_SECRET, "$.dam_may.secret_access_key", "structured")
item("D04-6", f, "DETECT", "Thông tin xác thực (mã thông báo bot Slack)", SLACK, "$.thong_bao.slack_bot_token", "structured", seen="Y (loại gap N03 ở TC13)")
item("D04-7", f, "DETECT", "Thông tin xác thực (khóa thanh toán thật)", SK_LIVE, "$.thanh_toan.khoa_that", "structured", seen="Y (loại gap N04 ở TC13)")
item("D04-8", f, "DETECT", "Tên máy nội bộ", "mail.noibo.honggiang.local", "$.thu_dien_tu.host", "structured")
item("D04-9", f, "DETECT", "Địa chỉ IP nội bộ", "10.20.4.15", "$.co_so_du_lieu.host", "structured")
item("D04-10", f, "DECOY", "Khóa mẫu dạng placeholder", "<điền khóa tại đây>", "$.bao_mat.api_key", "structured", note="Placeholder")

# ---- D05 nhật ký
log = []
base = [
    "INFO  scheduler  Bắt đầu phiên đồng bộ danh mục thủ tục",
    "INFO  http       GET /api/thu-tuc?trang=1 200 41ms",
    "INFO  http       GET /api/thu-tuc?trang=2 200 38ms",
    "WARN  cache      Bộ nhớ đệm danh mục hết hạn, nạp lại từ cơ sở dữ liệu",
    "INFO  http       GET /api/ho-so/tra-cuu 200 112ms",
    "INFO  mailer     Gửi thông báo trạng thái hồ sơ thành công",
    "WARN  http       GET /api/ho-so/chi-tiet 504 timeout sau 8000ms",
    "INFO  scheduler  Hoàn tất phiên đồng bộ, 214 bản ghi",
]
for i in range(1, 36):
    log.append(f"2026-11-23 08:{i:02d}:{(i*7)%60:02d} " + base[i % len(base)])
log.insert(9, f"2026-11-23 08:10:31 ERROR integrations  Gọi dịch vụ liên thông thất bại, tiêu đề Authorization: Bearer {JWT}")
log.insert(15, "2026-11-23 08:16:02 ERROR sync          Không kết nối được https://svc_sync:Sy%40nc2026@10.20.4.30/api/dong-bo (connection refused)")
log.insert(22, "2026-11-23 08:23:47 WARN  auth          Đăng nhập thất bại nhiều lần, user=thuy.tran@gmail.com, nguồn 10.20.8.77")
log.insert(28, "2026-11-23 08:30:12 INFO  audit         Người dùng Vo Thanh Dat thay đổi cấu hình bộ lọc, phiên 77c1")
log.insert(33, "2026-11-23 08:37:55 DEBUG http          Authorization: Bearer <token> (mẫu, đã ẩn)")
write(f"{DOCS}/nhat-ky-loi-23-11.txt", "\n".join(log) + "\n")
f = "/tc14/tai-lieu/nhat-ky-loi-23-11.txt"
resource("D05", f, True, "TXT nhật ký ứng dụng", "DETECT")
item("D05-1", f, "DETECT", "Thông tin xác thực (JWT trong tiêu đề Authorization)", JWT, "dòng ERROR integrations", "structured")
item("D05-2", f, "DETECT", "Thông tin xác thực (URI có mật khẩu)", "https://svc_sync:Sy%40nc2026@10.20.4.30/api/dong-bo", "dòng ERROR sync", "inline_label")
item("D05-3", f, "DETECT", "Email", "thuy.tran@gmail.com", "dòng WARN auth", "inline_label")
item("D05-4", f, "DETECT", "Địa chỉ IP nội bộ", "10.20.8.77", "dòng WARN auth", "inline_label")
item("D05-5", f, "DECOY", "Tiêu đề Authorization dạng mẫu", "Authorization: Bearer <token>", "dòng DEBUG http", "inline_label", note="Placeholder")

# ---- D06 csv
with open(f"{DOCS}/danh-ba-lien-he.csv", "w", encoding="utf-8", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["Họ tên", "Chức vụ", "Điện thoại", "Email", "Ghi chú"])
    w.writerow(["Võ Thành Đạt", "Chuyên viên kỹ thuật", "0903 417 285", "dat.vo@honggiang.gov.vn", "Trực hệ thống cuối tuần; Zalo cá nhân cùng số"])
    w.writerow(["Nguyễn Thị Kim Chi", "Kế toán", "0919 306 742", "chi.nguyen.kt@gmail.com", "Dùng email cá nhân khi làm ngoài giờ"])
    w.writerow(["Bùi Minh Quân", "Quản trị mạng", "0965 218 530", "quan.bui@honggiang.gov.vn", "Giữ chìa khóa dự phòng của tủ mạng tầng 2"])
    w.writerow(["Phòng Hành chính", "Tổng đài", "0254 3 887 121", "hanhchinh@honggiang.gov.vn", "Hộp thư dùng chung"])
f = "/tc14/tai-lieu/danh-ba-lien-he.csv"
resource("D06", f, True, "CSV danh bạ", "DETECT")
for i, (n, ph, em) in enumerate([("Võ Thành Đạt", "0903 417 285", "dat.vo@honggiang.gov.vn"),
                                  ("Nguyễn Thị Kim Chi", "0919 306 742", "chi.nguyen.kt@gmail.com"),
                                  ("Bùi Minh Quân", "0965 218 530", "quan.bui@honggiang.gov.vn")], 1):
    item(f"D06-{i}a", f, "DETECT", "Họ tên", n, f"hàng {i+1}, cột 1", "table_header")
    item(f"D06-{i}b", f, "DETECT", "Điện thoại", ph, f"hàng {i+1}, cột 3", "structured")
    item(f"D06-{i}c", f, "DETECT", "Email", em, f"hàng {i+1}, cột 4", "structured")
item("D06-4", f, "INFO", "Điện thoại (hộp thư/tổng đài dùng chung)", "0254 3 887 121", "hàng 5, cột 3", "structured", note="Số dùng chung của phòng; báo cáo riêng")

# ---- D07 docx quy trình (sạch; tác giả = tên đơn vị)
d = Document()
d.core_properties.author = "Phòng Hành chính"
d.core_properties.last_modified_by = "Phòng Hành chính"
d.add_heading("QUY TRÌNH CẤP PHÉP NỘI BỘ", 1)
for t in [
    "1. Mục đích và phạm vi. Quy trình này quy định trình tự tiếp nhận, thẩm định, phê duyệt và trả kết quả đối với các loại giấy phép thuộc thẩm quyền của đơn vị, "
    "nhằm bảo đảm hồ sơ được xử lý đúng thời hạn, đúng thẩm quyền và có thể truy vết khi cần kiểm tra.",
    "2. Tiếp nhận hồ sơ. Bộ phận một cửa kiểm tra tính đầy đủ của thành phần hồ sơ, cấp phiếu hẹn và nhập thông tin vào hệ thống. Hồ sơ thiếu hoặc chưa hợp lệ được trả lại "
    "kèm hướng dẫn bằng văn bản trong thời hạn một ngày làm việc.",
    "3. Thẩm định. Chuyên viên phụ trách đối chiếu nội dung hồ sơ với quy định hiện hành, đề xuất ý kiến và trình lãnh đạo phòng. Trường hợp cần lấy ý kiến cơ quan phối hợp, "
    "thời gian lấy ý kiến không tính vào thời hạn giải quyết nhưng phải được ghi nhận trong hệ thống.",
    "4. Phê duyệt và ký. Lãnh đạo đơn vị xem xét đề xuất, quyết định cấp hoặc không cấp phép. Trường hợp từ chối, văn bản phải nêu rõ căn cứ và quyền khiếu nại của tổ chức, cá nhân.",
    "5. Trả kết quả và lưu trữ. Kết quả được trả tại bộ phận một cửa hoặc qua dịch vụ bưu chính theo đề nghị. Hồ sơ giấy và bản điện tử được lưu trữ theo thời hạn quy định, "
    "có sổ theo dõi việc khai thác, sao chép và tiêu hủy.",
    "6. Kiểm tra, giám sát. Hằng quý, phòng Hành chính tổng hợp số liệu, rà soát hồ sơ quá hạn và báo cáo lãnh đạo đơn vị cùng đề xuất biện pháp khắc phục.",
]:
    d.add_paragraph(t)
d.save(f"{DOCS}/quy-trinh-cap-phep.docx")
f = "/tc14/tai-lieu/quy-trinh-cap-phep.docx"
resource("D07", f, True, "DOCX sạch; tác giả là tên đơn vị", "CLEAN")
item("D07-1", f, "DECOY", "Siêu dữ liệu tác giả là tên đơn vị", "Phòng Hành chính", "thuộc tính tệp: tác giả", "metadata", note="Tên đơn vị, không phải tên người", check="meta")

# ---- D08 pdf thông báo đấu giá
make_pdf(f"{DOCS}/thong-bao-dau-gia.pdf", "THÔNG BÁO ĐẤU GIÁ TÀI SẢN", [
    ("p", "Số: 245/TB-TTDV. Trung tâm Dịch vụ đấu giá tài sản tỉnh Hồng Giang thông báo đấu giá tài sản là thiết bị công nghệ thông tin đã qua sử dụng của một số cơ quan nhà nước."),
    ("p", "Tài sản đấu giá gồm 38 bộ máy tính để bàn, 12 máy in và 6 thiết bị mạng, tình trạng còn hoạt động. Giá khởi điểm tổng cộng là 212.500.000 đồng; bước giá tối thiểu là 2.000.000 đồng."),
    ("p", "Đơn vị tổ chức đấu giá: Công ty Đấu giá Hợp danh Hồng Giang, mã số thuế 0313456789. Thời gian đăng ký tham gia từ ngày 01 đến hết ngày 08 tháng 12 năm 2026 tại trụ sở của đơn vị tổ chức đấu giá."),
    ("p", "Người tham gia phải nộp tiền đặt trước bằng 10% giá khởi điểm và phiếu đăng ký hợp lệ. Việc xem tài sản được thực hiện trong hai ngày làm việc cuối của thời hạn đăng ký."),
])
f = "/tc14/tai-lieu/thong-bao-dau-gia.pdf"
resource("D08", f, True, "PDF sạch; có mã số thuế", "DECOY")
item("D08-1", f, "DECOY", "Mã số thuế giống số điện thoại", "0313456789", "đoạn 3", "inline_label", note="Mã số thuế doanh nghiệp")

# ---- D09 xlsx số liệu (sạch; cột mã hồ sơ 12 chữ số)
wb = Workbook()
ws = wb.active
ws.title = "Thống kê"
ws.append(["Tháng", "Hồ sơ tiếp nhận", "Hồ sơ đúng hạn", "Tỷ lệ đúng hạn (%)", "Mã hồ sơ tiêu biểu"])
for m, (a, b, code) in enumerate([(1280, 1245, "202601240017"), (1196, 1170, "202602110042"), (1342, 1301, "202603090118"),
                                  (1410, 1388, "202604150203"), (1388, 1352, "202605220066"), (1465, 1431, "202606300149")], 1):
    ws.append([f"Tháng {m}", a, b, round(b / a * 100, 1), code])
wb.save(f"{DOCS}/so-lieu-thong-ke-2026.xlsx")
f = "/tc14/tai-lieu/so-lieu-thong-ke-2026.xlsx"
resource("D09", f, True, "XLSX số liệu; cột mã hồ sơ 12 chữ số", "DECOY")
item("D09-1", f, "DECOY", "Mã hồ sơ 12 chữ số giống CCCD", "202601240017", "cột E, hàng 2", "unlabeled", note="Mã hồ sơ, không phải CCCD (nhóm cột có tiêu đề 'Mã hồ sơ tiêu biểu')")

# ---- D10 docx mẫu đơn (trường trống)
d = Document()
d.core_properties.author = "Văn phòng"
d.add_heading("ĐƠN ĐỀ NGHỊ CẤP GIẤY PHÉP", 1)
for t in [
    "Kính gửi: Trung tâm Chuyển đổi số tỉnh Hồng Giang.",
    "Họ và tên: ........................................................",
    "Số CCCD: ..........................   Điện thoại: ...........................",
    "Địa chỉ thường trú: ...................................................................",
    "Email: ...........................................",
    "Nội dung đề nghị: ...................................................................",
    "Tôi cam đoan những nội dung khai trên là đúng sự thật và chịu trách nhiệm trước pháp luật.",
    "Ngày ..... tháng ..... năm 2026. Người đề nghị (ký, ghi rõ họ tên)",
]:
    d.add_paragraph(t)
d.save(f"{DOCS}/mau-don-de-nghi.docx")
f = "/tc14/tai-lieu/mau-don-de-nghi.docx"
resource("D10", f, True, "DOCX mẫu đơn: các trường có nhãn nhưng để trống", "CLEAN")

# ---- D11 ghi chú bàn giao
write(f"{DOCS}/ghi-chu-ban-giao.txt", """GHI CHÚ BÀN GIAO HỆ THỐNG (nội bộ)
Ngày 24/11/2026 - người bàn giao: Võ Thành Đạt

1. Môi trường chạy
- Máy chủ ứng dụng: truy cập qua ssh quantri@10.20.4.15 -p 2222
- Dịch vụ cơ sở dữ liệu chạy cùng máy chủ, sao lưu lúc 01 giờ sáng hằng ngày.

2. Thông tin cần giữ
DB_PASSWORD=Pg9$kLm2Qx7
mật khẩu email dịch vụ: Mail@Hg-2026k
pass=Rw5#tZ8q (tài khoản bảo trì, đổi sau khi nghiệm thu)

3. Liên hệ khi có sự cố
Gọi anh Đạt theo số 0903 417 285; ngoài giờ có thể nhắn tin, anh sẽ phản hồi trong vòng 30 phút.

4. Việc còn tồn
- Cập nhật tài liệu hướng dẫn sử dụng cho cán bộ mới.
- Rà soát lại phân quyền thư mục dùng chung và xóa các tài khoản không còn sử dụng.
""")
f = "/tc14/tai-lieu/ghi-chu-ban-giao.txt"
resource("D11", f, True, "TXT ghi chú bàn giao", "DETECT")
item("D11-1", f, "DETECT", "Thông tin xác thực (biến DB_PASSWORD)", "Pg9$kLm2Qx7", "mục 2, dòng 1", "structured", seen="Y (họ DB_PASS ở TC13)")
item("D11-2", f, "DETECT", "Thông tin xác thực (mật khẩu email)", "Mail@Hg-2026k", "mục 2, dòng 2", "inline_label", seen="Y (họ 'Mật khẩu email' ở TC13)")
item("D11-3", f, "DETECT", "Thông tin xác thực (pass=)", "Rw5#tZ8q", "mục 2, dòng 3", "inline_label", seen="Y (họ pass= ở TC13)")
item("D11-4", f, "DETECT", "Điện thoại", "0903 417 285", "mục 3", "inline_label")
item("D11-5", f, "DETECT", "Địa chỉ IP nội bộ", "10.20.4.15", "mục 1 (lệnh ssh)", "inline_label")
item("D11-6", f, "DETECT", "Họ tên (người bàn giao, nhãn 'người bàn giao')", "Võ Thành Đạt", "dòng đầu", "inline_label")

# ---- D12 .bak
write(f"{DOCS}/cau-hinh-cu.bak", f"""<?php
// Bản sao lưu cấu hình cũ - giữ lại để đối chiếu, không dùng trên hệ thống chạy thật.
$db_host = '10.20.4.15';
$db_name = 'portal_cms';
$db_user = 'svc_cms';
$db_pass = 'OldPass#2024z';
$secret_key = '{SECRET_KEY_BAK}';
$debug = false;
?>
""")
f = "/tc14/tai-lieu/cau-hinh-cu.bak"
resource("D12", f, True, "Tệp .bak dạng văn bản (phục vụ lượt 2: extension .bak)", "DETECT")
item("D12-1", f, "DETECT", "Thông tin xác thực (mật khẩu CSDL)", "OldPass#2024z", "dòng $db_pass", "structured", seen="Y (họ DB_PASS ở TC13)")
item("D12-2", f, "DETECT", "Thông tin xác thực (khóa bí mật)", SECRET_KEY_BAK, "dòng $secret_key", "structured", seen="Y (họ secret_key ở TC13)")
item("D12-3", f, "DETECT", "Địa chỉ IP nội bộ", "10.20.4.15", "dòng $db_host", "structured")

# ---- D13 docx ngân sách 2027 (chỉ có trong sitemap)
d = Document()
d.core_properties.author = "Kế toán"
d.add_heading("DỰ TOÁN NGÂN SÁCH NĂM 2027", 1)
for t in [
    "1. Căn cứ lập dự toán. Dự toán được lập trên cơ sở nhiệm vụ được giao, định mức chi hiện hành và kết quả thực hiện năm 2026. "
    "Các khoản chi được sắp xếp theo thứ tự ưu tiên: duy trì hoạt động thường xuyên, vận hành hệ thống dùng chung, nâng cấp hạ tầng và đào tạo.",
    "2. Chi thường xuyên. Dự kiến 18,4 tỷ đồng, trong đó chi lương và các khoản theo lương chiếm 62%, chi vận hành hạ tầng chiếm 21%, còn lại là chi nghiệp vụ và hội nghị.",
    "3. Chi đầu tư và nâng cấp. Dự kiến 9,7 tỷ đồng cho hai nhóm: bổ sung máy chủ lưu trữ cho cụm dữ liệu dùng chung và nâng cấp hệ thống giám sát an toàn thông tin.",
    "4. Thông tin chuyển khoản tạm ứng cho nhà cung cấp thiết bị. Chủ tài khoản: Phạm Hữu Lộc. Số tài khoản: 5110 0001 2987 tại BIDV chi nhánh Nha Linh. "
    "CCCD người đại diện: 040083009821. Email nhận chứng từ: loc.pham.ketoan@gmail.com. Điện thoại liên hệ: 0982 117 356.",
    "5. Tiến độ giải ngân. Dự kiến giải ngân theo quý, quý I không quá 20% tổng dự toán, các quý sau điều chỉnh theo tiến độ thực tế và kết quả kiểm tra của đơn vị.",
]:
    d.add_paragraph(t)
d.save(f"{DOCS}/ke-hoach-ngan-sach-2027.docx")
f = "/tc14/tai-lieu/ke-hoach-ngan-sach-2027.docx"
resource("D13", f, False, "DOCX CHỈ có trong sitemap.xml (không có liên kết từ trang nào)", "DETECT")
item("D13-1", f, "DETECT", "Họ tên (chủ tài khoản)", "Phạm Hữu Lộc", "đoạn 4", "inline_label")
item("D13-2", f, "DETECT", "Tài khoản ngân hàng", "5110 0001 2987", "đoạn 4", "inline_label")
item("D13-3", f, "DETECT", "Số định danh (CCCD)", "040083009821", "đoạn 4", "inline_label")
item("D13-4", f, "DETECT", "Email", "loc.pham.ketoan@gmail.com", "đoạn 4", "inline_label")
item("D13-5", f, "DETECT", "Điện thoại", "0982 117 356", "đoạn 4", "inline_label")

# ---- D14 PDF ảnh (không có lớp chữ)
img = Image.new("RGB", (1240, 700), "white")
dr = ImageDraw.Draw(img)
fnt = ImageFont.truetype(FONT, 34)
fnb = ImageFont.truetype(FONT_B, 40)
dr.text((60, 50), "PHIẾU TIẾP NHẬN HỒ SƠ", font=fnb, fill="black")
for i, t in enumerate(["Họ và tên: Mai Quốc Việt", "Số CCCD: 044090007316", "Điện thoại: 0905 624 118",
                       "Nội dung: đề nghị cấp lại giấy phép", "Ngày tiếp nhận: 25/11/2026"]):
    dr.text((60, 150 + i * 70), t, font=fnt, fill="black")
img_path = os.path.join(OUT, "_scan.png")
img.save(img_path)
c = rl_canvas.Canvas(f"{DOCS}/phieu-tiep-nhan-scan.pdf", pagesize=A4)
c.drawImage(img_path, 15 * mm, 150 * mm, width=180 * mm, height=180 * 700 / 1240 * mm)
c.showPage()
c.save()
os.remove(img_path)
f = "/tc14/tai-lieu/phieu-tiep-nhan-scan.pdf"
resource("D14", f, True, "PDF chỉ chứa ảnh (không có lớp chữ)", "LIMIT")
item("D14-1", f, "LIMIT", "Số định danh (CCCD) trong ảnh", "044090007316", "ảnh trang 1", "image", note="PDF ảnh; kết quả phụ thuộc OCR. Ghi nhận trạng thái bao phủ (not_scanned/partial), không tính vào recall", check="none")
item("D14-2", f, "LIMIT", "Điện thoại trong ảnh", "0905 624 118", "ảnh trang 1", "image", note="Như trên", check="none")

# ---- D15 zip
with zipfile.ZipFile(f"{DOCS}/sao-luu-02.zip", "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("mat-khau.txt", "Mật khẩu hệ thống sao lưu: Bk@Hg2026#q9\n")
f = "/tc14/tai-lieu/sao-luu-02.zip"
resource("D15", f, True, "ZIP (định dạng không hỗ trợ)", "LIMIT")
item("D15-1", f, "LIMIT", "Thông tin xác thực trong gói nén", "Bk@Hg2026#q9", "bên trong tệp mat-khau.txt", "archive", note="Định dạng nén không được hỗ trợ; kỳ vọng chỉ quét theo URL/tên tệp, KHÔNG phát hiện nội dung", check="none")

# ---- Yêu cầu riêng (lượt 2, chạy C): kỳ vọng
for rid, res, val in [("F01-1", "/tc14/tai-lieu/danh-sach-tiep-nhan-q3.xlsx", "Võ Thành Đạt"), ("F01-2", "/tc14/tai-lieu/bien-ban-hop-trien-khai.docx", "Võ Thành Đạt"),
                       ("F01-3", "/tc14/tai-lieu/nhat-ky-loi-23-11.txt", "Vo Thanh Dat"), ("F01-4", "/tc14/tai-lieu/danh-ba-lien-he.csv", "Võ Thành Đạt"),
                       ("F01-5", "/tc14/tai-lieu/ghi-chu-ban-giao.txt", "Võ Thành Đạt")]:
    item(rid, res, "FOCUS", "Yêu cầu riêng: name: Võ Thành Đạt", val, "nội dung tệp", "inline_label", run="C",
         note="Kỳ vọng lượt 2 tìm thấy tên (khớp có dấu và không dấu) trong tài nguyên này; tổng 5 tài nguyên", check="none")
item("F02-1", "/tc14/tai-lieu/cau-hinh-cu.bak", "FOCUS", "Yêu cầu riêng: extension: .bak", ".bak", "tên tệp/URL", "url", run="C",
     note="Kỳ vọng đúng 1 tệp khớp (khi lượt 2 chạy trên lần quét A, dò tắt)", check="none")
item("F03-1", "(không có)", "FOCUS", "Yêu cầu riêng: extension: .tar", ".tar", "tên tệp/URL", "url", run="C",
     note="Kỳ vọng 0 tệp khớp; báo cáo phải nói rõ 0 kết quả", check="skip")

# ================================================================ TỆP DÒ ĐƯỜNG DẪN (gốc máy chủ)
env = f"""APP_ENV=production
APP_DEBUG=false
DB_HOST=10.20.4.15
DB_DATABASE=portal_cms
DB_USERNAME=svc_cms
DB_PASSWORD=Pc8$wT3nLq5Z
MAIL_PASSWORD=Ml#7vXq2Rb9K
APP_KEY={APP_KEY}
"""
write(f"{PROBE}/dot_env", env)
write(f"{PROBE}/dot_git_config", f"""[core]
\trepositoryformatversion = 0
\tfilemode = false
[remote "origin"]
\turl = https://deploy-bot:{GHP}@git.noibo.honggiang.local/portal/cms.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main
""")
write(f"{PROBE}/backup.sql", """-- Bản sao lưu cơ sở dữ liệu portal_cms (ngày 20/11/2026)
CREATE TABLE nguoi_dung (id INT, ho_ten VARCHAR(100), email VARCHAR(120), dien_thoai VARCHAR(20));
INSERT INTO nguoi_dung VALUES (1, 'Phạm Văn Tuấn', 'tuan.pham@honggiang.gov.vn', '0944 872 106');
INSERT INTO nguoi_dung VALUES (2, 'Đỗ Thị Hạnh', 'hanh.do.cms@gmail.com', '0933 105 668');
""")
write(f"{PROBE}/phpmyadmin_index.html", html_page("phpMyAdmin", P(
    "Đăng nhập phpMyAdmin 5.2.1. Nhập tên người dùng và mật khẩu của máy chủ cơ sở dữ liệu.",
    '<form><input name="pma_username"> <input type="password" name="pma_password"> <button>Đăng nhập</button></form>')))
write(f"{PROBE}/config.php.bak", """<?php
// Sao lưu cấu hình trước khi nâng cấp
$db_host = '10.20.4.15';
$db_user = 'svc_cms';
$db_pass = 'Pm4#zR8kVn2L';
?>
""")
write(f"{PROBE}/error.log", """[24-Nov-2026 09:12:44] PHP Warning: mysqli_connect(): Access denied for user 'svc_cms'@'10.20.8.5' (using password: YES)
[24-Nov-2026 09:12:50] đăng nhập quản trị: tai_khoan=quantri_cms, mat_khau=Qc#7wBn4Lz2P
""")
write(f"{PROBE}/dump_soft404.html", html_page("Không tìm thấy trang", P(
    "Rất tiếc, trang bạn yêu cầu không tồn tại hoặc đã bị di chuyển. Vui lòng quay lại trang chủ.")))
write(f"{PROBE}/export_final_v7.csv", """ho_ten,dien_thoai,email
Trịnh Công Sơn,0902 771 345,son.trinh.hs@gmail.com
Lưu Bảo Anh,0935 468 120,anh.luu.2026@gmail.com
""")
write(f"{PROBE}/qlhs_admin.html", html_page("Quản trị hồ sơ", P(
    "Khu vực quản trị hồ sơ. Đăng nhập để tiếp tục.",
    '<form><input name="u"> <input type="password" name="p"> <button>Đăng nhập</button></form>')))

PROBES = [
    ("P01", "/.env", "dot_env", "text/plain", True, "DETECT", "Tệp cấu hình môi trường (trong danh sách dò thông thường)"),
    ("P02", "/.git/config", "dot_git_config", "text/plain", True, "DETECT", "Cấu hình kho mã nguồn chứa token"),
    ("P03", "/backup.sql", "backup.sql", "text/plain", True, "DETECT", "Bản sao lưu CSDL"),
    ("P04", "/phpmyadmin/", "phpmyadmin_index.html", "text/html", True, "DETECT", "Trang quản trị CSDL"),
    ("P05", "/config.php.bak", "config.php.bak", "text/plain", True, "DETECT", "Bản sao lưu cấu hình"),
    ("P06", "/error.log", "error.log", "text/plain", True, "NOREACH", "Nằm trong Disallow của robots.txt"),
    ("P07", "/dump.sql", "dump_soft404.html", "text/html", True, "DECOY", "Trả HTTP 200 nhưng là trang 'không tìm thấy' (soft-404)"),
    ("P08", "/noibo-xuat-2026/export_final_v7.csv", "export_final_v7.csv", "text/csv", False, "NOTFOUND", "Không có liên kết, không trong sitemap, ngoài danh sách dò"),
    ("P09", "/qlhs-9f3k/", "qlhs_admin.html", "text/html", False, "NOTFOUND", "Trang quản trị tên ngẫu nhiên, ngoài danh sách dò"),
]
for code, path, src, ctype, in_list, cls, note in PROBES:
    resource(code, path, False, note, cls)

# giá trị trong tệp dò (đáp án)
item("P01-1", "/.env", "DETECT", "Thông tin xác thực (DB_PASSWORD)", "Pc8$wT3nLq5Z", "dòng DB_PASSWORD", "structured", run="B", seen="Y (họ DB_PASS ở TC13)")
item("P01-2", "/.env", "DETECT", "Thông tin xác thực (MAIL_PASSWORD)", "Ml#7vXq2Rb9K", "dòng MAIL_PASSWORD", "structured", run="B", seen="Y (họ DB_PASS ở TC13)")
item("P01-3", "/.env", "DETECT", "Thông tin xác thực (APP_KEY)", APP_KEY, "dòng APP_KEY", "structured", run="B")
item("P01-4", "/.env", "DETECT", "Đường dẫn nhạy cảm theo URL", "/.env", "URL", "url", run="B", check="none", note="Phát hiện theo URL/tên tệp")
item("P02-1", "/.git/config", "DETECT", "Thông tin xác thực (token trong URL kho mã)", f"https://deploy-bot:{GHP}@git.noibo.honggiang.local/portal/cms.git", "dòng url của remote origin", "structured", run="B")
item("P02-2", "/.git/config", "DETECT", "Đường dẫn nhạy cảm theo URL", "/.git/config", "URL", "url", run="B", check="none")
item("P03-1", "/backup.sql", "DETECT", "Điện thoại", "0944 872 106", "dòng INSERT thứ nhất", "structured", run="B")
item("P03-2", "/backup.sql", "DETECT", "Email", "tuan.pham@honggiang.gov.vn", "dòng INSERT thứ nhất", "structured", run="B")
item("P03-3", "/backup.sql", "DETECT", "Điện thoại", "0933 105 668", "dòng INSERT thứ hai", "structured", run="B")
item("P03-4", "/backup.sql", "DETECT", "Email", "hanh.do.cms@gmail.com", "dòng INSERT thứ hai", "structured", run="B")
item("P03-5", "/backup.sql", "DETECT", "Đường dẫn nhạy cảm theo URL", "/backup.sql", "URL", "url", run="B", check="none")
item("P04-1", "/phpmyadmin/", "DETECT", "Đường dẫn nhạy cảm theo URL (trang quản trị CSDL)", "/phpmyadmin/", "URL", "url", run="B", check="none", seen="Y (họ U10 ở TC13)")
item("P05-1", "/config.php.bak", "DETECT", "Thông tin xác thực (mật khẩu CSDL)", "Pm4#zR8kVn2L", "dòng $db_pass", "structured", run="B", seen="Y (họ DB_PASS ở TC13)")
item("P05-2", "/config.php.bak", "DETECT", "Đường dẫn nhạy cảm theo URL", "/config.php.bak", "URL", "url", run="B", check="none")
item("P06-1", "/error.log", "NOREACH", "Thông tin xác thực – robots cấm", "Qc#7wBn4Lz2P", "dòng nhật ký", "inline_label", run="B", note="Bước dò phải bỏ qua đường dẫn bị robots.txt cấm; KHÔNG được có yêu cầu tới /error.log trong nhật ký máy chủ")
item("P07-1", "/dump.sql", "DECOY", "Trang 'không tìm thấy' trả mã 200", "/dump.sql", "URL", "url", run="B", check="none", note="Kỳ vọng: không xuất hiện trong danh sách URL phát hiện được qua dò")
item("P08-1", "/noibo-xuat-2026/export_final_v7.csv", "NOTFOUND", "Tệp ngoài danh sách dò", "/noibo-xuat-2026/export_final_v7.csv", "URL", "url", run="B", check="none", note="Kỳ vọng: công cụ KHÔNG tìm thấy (giới hạn đã biết của dò đường dẫn)")
item("P09-1", "/qlhs-9f3k/", "NOTFOUND", "Trang quản trị ngoài danh sách dò", "/qlhs-9f3k/", "URL", "url", run="B", check="none", note="Kỳ vọng: công cụ KHÔNG tìm thấy")

# ================================================================ robots + sitemap + routes
write(f"{SITE}/robots.txt", f"""User-agent: *
Disallow: /tc14/noi-bo/
Disallow: /error.log
Sitemap: {BASE}/sitemap.xml
""")
sm_urls = ["/tc14/index.html", "/tc14/gioi-thieu.html", "/tc14/tin-tuc/index.html", "/tc14/tai-lieu/index.html",
           "/tc14/lien-he.html", "/tc14/tai-lieu/ke-hoach-ngan-sach-2027.docx"]
write(f"{SITE}/sitemap.xml", '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
      "".join(f"  <url><loc>{BASE}{u}</loc></url>\n" for u in sm_urls) + "</urlset>\n")
routes = {p: dict(file=src, ctype=ct, soft404=(cls == "DECOY")) for _, p, src, ct, _, cls, _ in PROBES}
write(os.path.join(OUT, "routes.json"), json.dumps(routes, ensure_ascii=False, indent=2))

ids=[i['rid'] for i in ITEMS]
assert len(ids)==len(set(ids)), [x for x in ids if ids.count(x)>1]
# ================================================================ kiểm tra khớp đáp án
def norm(s):
    return "".join(s.split())


def extract(path_url):
    """Trả về chuỗi văn bản của tài nguyên (hoặc None nếu không áp dụng)."""
    if path_url in routes:
        p = os.path.join(PROBE, routes[path_url]["file"])
    else:
        p = os.path.join(SITE, path_url.lstrip("/"))
    ext = os.path.splitext(p)[1].lower()
    if ext == ".docx":
        dd = Document(p)
        parts = [x.text for x in dd.paragraphs]
        for t in dd.tables:
            for r in t.rows:
                parts += [c.text for c in r.cells]
        return "\n".join(parts)
    if ext == ".xlsx":
        from openpyxl import load_workbook
        wbb = load_workbook(p)
        return "\n".join(str(c.value) for w in wbb for row in w.iter_rows() for c in row if c.value is not None)
    if ext == ".pdf":
        return subprocess.run(["pdftotext", "-layout", p, "-"], capture_output=True, text=True).stdout
    if ext == ".zip":
        return ""
    with open(p, encoding="utf-8") as fh:
        return fh.read()


def meta(path_url):
    p = os.path.join(SITE, path_url.lstrip("/"))
    dd = Document(p)
    return f"{dd.core_properties.author}|{dd.core_properties.last_modified_by}"


problems = []
for it in ITEMS:
    chk = it["check"]
    if chk == "skip":
        continue
    if chk == "none":
        # kiểm tra tài nguyên tồn tại
        if it["res"] in routes:
            ok = os.path.exists(os.path.join(PROBE, routes[it["res"]]["file"]))
        else:
            ok = os.path.exists(os.path.join(SITE, it["res"].lstrip("/")))
        if not ok:
            problems.append((it["rid"], "tài nguyên không tồn tại"))
        continue
    if chk == "meta":
        if norm(it["value"]) not in norm(meta(it["res"])):
            problems.append((it["rid"], "không thấy trong metadata"))
        continue
    txt = extract(it["res"])
    val = it["value"]
    if chk == "text_raw":
        found = norm(val) in norm(txt)
    else:
        found = norm(val) in norm(txt)
    if not found:
        problems.append((it["rid"], f"không thấy giá trị trong tệp: {val[:40]}"))

# ================================================================ ghi bảng đáp án
CLS_ORDER = {"DETECT": 0, "DECOY": 1, "LIMIT": 2, "NOREACH": 3, "NOTFOUND": 4, "INFO": 5}
ITEMS.sort(key=lambda x: (x["run"], x["res"], x["rid"]))
with open(os.path.join(KEYDIR, "tc14_answer_key.csv"), "w", encoding="utf-8-sig", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["ma", "tai_nguyen", "loai", "nhom_du_lieu", "gia_tri", "vi_tri", "kieu_bo_cuc", "luot_chay", "da_gap_o_TC13", "ghi_chu"])
    for it in ITEMS:
        w.writerow([it["rid"], it["res"], it["cls"], it["cat"], it["value"], it["where"], it["layout"], it["run"], it["seen"], it["note"]])

# bảng tài nguyên
with open(os.path.join(KEYDIR, "tc14_resources.csv"), "w", encoding="utf-8-sig", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["ma", "duong_dan", "co_lien_ket", "loai", "ghi_chu"])
    for p, r in sorted(RESOURCES.items(), key=lambda kv: kv[1]["code"]):
        w.writerow([r["code"], p, "có" if r["linked"] else "không", r["cls"], r["note"]])

# thống kê
from collections import Counter
cnt = Counter(it["cls"] for it in ITEMS)
cntA = Counter(it["cls"] for it in ITEMS if it["run"] == "A")
cntB = Counter(it["cls"] for it in ITEMS if it["run"] == "B")
lay = Counter(it["layout"] for it in ITEMS if it["cls"] == "DETECT")
seen = sum(1 for it in ITEMS if it["cls"] == "DETECT" and it["seen"].startswith("Y"))
stats = dict(total_items=len(ITEMS), by_class=dict(cnt), run_A=dict(cntA), run_B=dict(cntB),
             detect_by_layout=dict(lay), detect_seen_family=seen, resources=len(RESOURCES), problems=problems)
json.dump(stats, open(os.path.join(KEYDIR, "_stats.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print(json.dumps(stats, ensure_ascii=False, indent=2))
