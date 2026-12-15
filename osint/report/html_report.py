"""P31 – Reporter: dựng ``report.html`` (một file, không phụ thuộc mạng) từ tài liệu ``findings.json``.

An toàn: mọi chuỗi lấy từ dữ liệu đều qua ``html.escape``; trang có Content-Security-Policy chỉ cho phép
script có nonce và không cho tải tài nguyên ngoài. Dữ liệu không được nhúng dưới dạng JSON trong script:
lọc dùng thuộc tính ``data-*`` đã escape.
"""

from __future__ import annotations

from html import escape
from typing import Any, Mapping, Sequence

from .findings import SCAN_BLOCKER_FLAGS, resource_label

MAX_RESOURCES_SHOWN = 3
MAX_LOCATIONS_SHOWN = 5

SEVERITY_LABELS = {"high": "Cao", "medium": "Trung bình", "low": "Thấp"}
CONFIDENCE_LABELS = {"high": "Cao", "medium": "Trung bình", "low": "Thấp"}
BLOCKER_GLOSS = {
    "collection_structure_errors": "Bản ghi Collection sai cấu trúc nên không được quét.",
    "collection_not_attempted": "Tệp chưa được thu thập (Collection chưa thử tải).",
    "content_not_collected": "Tệp chỉ được quét theo URL/tên tệp, nội dung chưa được tải.",
    "processing_not_success": "Tài nguyên xử lý chưa thành công hoàn toàn nên nội dung có thể thiếu.",
    "processing_missing": "Tài nguyên không có trong kết quả xử lý.",
    "processing_batch_errors": "Có lỗi ở mức lô khi xử lý.",
    "outcomes_write_failed": "Không ghi được một số file kết quả quét.",
    "engine:incomplete_results": "Một số kết quả của Rule chưa quét đầy đủ.",
    "engine:coverage_partial": "Một số tài nguyên chỉ quét được một phần nội dung.",
    "engine:coverage_not_scanned": "Một số tài nguyên không có nội dung để quét (chưa có OCR hoặc chưa trích được).",
    # P58: lần quét bị cắt giữa chừng
    "scan:stopped_discovery": "Người dùng dừng bước khám phá: chỉ có các URL đã khám phá được đến lúc dừng.",
    "scan:discovery_time_limit": "Đã hết thời gian khám phá tối đa: chỉ có các URL khám phá được đến lúc đó, có thể chưa đi hết trang web.",
    "scan:stopped_preview": "Người dùng dừng bước ước lượng dung lượng: danh sách tải chỉ gồm phần đã ước lượng.",
    "scan:stopped_collection": "Người dùng dừng bước tải: chỉ có các tệp đã tải đến lúc dừng.",
    "scan:size_limit": "Đã chạm trần tổng dung lượng tải: các tệp còn lại không được tải nội dung, chỉ quét theo URL/tên tệp.",
    "scan:request_budget": "Đã chạm trần số yêu cầu khi khám phá nên có thể chưa đi hết trang web.",
    "scan:url_budget": "Đã chạm trần số URL khi khám phá nên có thể chưa đi hết trang web.",
}

# Đơn vị của con số đi kèm mã chặn (để không hiểu nhầm số kết quả Rule là số tài nguyên).
BLOCKER_UNITS = {
    "collection_structure_errors": "bản ghi",
    "collection_not_attempted": "tệp",
    "content_not_collected": "tệp",
    "processing_not_success": "tài nguyên",
    "processing_missing": "tài nguyên",
    "processing_batch_errors": "lỗi",
    "outcomes_write_failed": "tệp",
    "engine:incomplete_results": "kết quả Rule",
    "engine:coverage_partial": "tài nguyên",
    "engine:coverage_not_scanned": "tài nguyên",
}

_CSS = """
:root{--bg:#fff;--surface:#fff;--ink:#172033;--muted:#647087;--line:#e3e8ef;--navy:#14243a;--blue:#2563eb;--blue-soft:#eaf1ff;
--red:#c62828;--red-soft:#fff0ef;--orange:#a85b08;--orange-soft:#fff5e8;--green:#18794e;--green-soft:#eaf8f0;--purple:#6941c6;
--mark:#ffe08a;--notice-bg:#fff8e9;--notice-line:#f3d9a6;--notice-ink:#71480b;--shadow:0 8px 28px rgba(18,35,58,.06);
--c-high:#cf6460;--c-med:#e2a24f;--c-low:#6c8fc9;--c-ok:#4ba67b;--track:#edf0f5;--head:#f7f9fc;--hero1:#f4f7fb;--hero2:#e9eff7;--hero-ink:#172033;--hero-sub:#44536b;--hero-mut:#647087;--hero-line:#d5dce7}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#11161c;--surface:#1a2129;--ink:#e6e9ed;--muted:#9aa5b1;--line:#2c3640;
--navy:#dbe6f5;--blue:#7fb0ff;--blue-soft:#1d2a3d;--red:#ff9d92;--red-soft:#3f1d1a;--orange:#f0c36a;--orange-soft:#3a2d10;--green:#6fd1a0;
--green-soft:#173326;--purple:#b9a2f0;--mark:#6b5410;--notice-bg:#3a3012;--notice-line:#5c4a14;--notice-ink:#f2dc9b;--shadow:none;
--c-high:#ff7b6b;--c-med:#f0b429;--c-low:#6aa6ee;--c-ok:#5cc28a;--track:#2a333c;--head:#202932;--hero1:#0d1722;--hero2:#18314d;--hero-ink:#fff;--hero-sub:#d7e2ef;--hero-mut:#b9cce2;--hero-line:#ffffff2b}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 Inter,"Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif}
a{color:var(--blue);text-decoration:none}button,input,select{font:inherit}
.wrap{max-width:1240px;margin:auto;padding:28px 24px 60px}
.topline{display:flex;justify-content:space-between;gap:16px;align-items:center;color:var(--muted);font-size:12px;margin-bottom:18px}
.brand{display:flex;align-items:center;gap:10px;font-weight:750;color:var(--navy);letter-spacing:.02em}
.hero{background:linear-gradient(115deg,var(--hero1),var(--hero2));color:var(--hero-ink);border:1px solid var(--hero-line);border-radius:18px;padding:30px 32px;box-shadow:var(--shadow)}
.eyebrow{font-size:11px;text-transform:uppercase;letter-spacing:.13em;color:var(--hero-mut);font-weight:700}
h1{font-size:28px;line-height:1.2;margin:9px 0 10px;letter-spacing:-.025em}
.subtitle{color:var(--hero-sub);max-width:820px;margin:0;overflow-wrap:anywhere}
.hero-meta{display:flex;flex-wrap:wrap;gap:22px;margin-top:24px;padding-top:18px;border-top:1px solid var(--hero-line)}
.hero-meta span{display:block;color:var(--hero-mut);font-size:11px;text-transform:uppercase;letter-spacing:.06em}
.hero-meta strong{display:block;color:var(--hero-ink);font-size:13px;margin-top:3px;font-weight:650;overflow-wrap:anywhere}
.notice{display:flex;gap:12px;background:var(--notice-bg);border:1px solid var(--notice-line);border-radius:12px;padding:13px 16px;margin:18px 0;color:var(--notice-ink)}
.notice .symbol{font-size:18px}
.nav{position:sticky;top:0;z-index:5;display:flex;gap:6px;flex-wrap:wrap;background:var(--bg);padding:8px 0;border-bottom:1px solid var(--line);margin:0 0 8px}
.nav a{color:var(--ink);padding:4px 12px;border-radius:999px;border:1px solid var(--line);background:var(--surface);font-size:13px}
.nav a:hover{border-color:var(--blue);color:var(--blue)}
.section{margin-top:28px;scroll-margin-top:52px}.section-head{display:flex;align-items:end;justify-content:space-between;gap:16px;margin-bottom:13px}
h2{font-size:17px;margin:0;color:var(--navy);letter-spacing:-.01em}.section-desc{font-size:12px;color:var(--muted);margin-top:3px}
h3{font-size:14px;margin:0 0 8px;color:var(--navy)}
.grid{display:grid;gap:14px}.kpis{grid-template-columns:repeat(4,minmax(0,1fr))}.cols{grid-template-columns:1.1fr .9fr}.two{grid-template-columns:repeat(2,minmax(0,1fr))}
.card{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:18px;box-shadow:var(--shadow)}
.kpi-label{font-size:12px;color:var(--muted);font-weight:600}.kpi-value{font-size:29px;font-weight:760;letter-spacing:-.04em;margin:7px 0 3px;color:var(--navy)}
.kpi-foot{font-size:11px;color:var(--muted)}.kpi-accent{height:3px;border-radius:5px;margin-top:13px;background:var(--line)}
.kpi-accent.red{background:var(--c-high)}.kpi-accent.blue{background:var(--c-low)}.kpi-accent.green{background:var(--c-ok)}.kpi-accent.orange{background:var(--c-med)}
.panel-title{font-weight:700;color:var(--navy);margin-bottom:14px}
.barrow{display:grid;grid-template-columns:150px 1fr 34px;gap:10px;align-items:center;margin:6px 0;font-size:12px;width:100%;border:0;background:none;color:var(--ink);text-align:left;padding:3px 0}
button.barrow{cursor:pointer}button.barrow:hover .bname{color:var(--blue)}
.bname{overflow-wrap:anywhere}.track{height:9px;border-radius:20px;background:var(--track);overflow:hidden}.fill{height:100%;border-radius:20px;background:var(--c-low)}
.fill.red{background:var(--c-high)}.fill.orange{background:var(--c-med)}.fill.green{background:var(--c-ok)}.fill.purple{background:#9175d1}
.bnum{text-align:right;font-weight:700;font-variant-numeric:tabular-nums}
.status{display:inline-flex;align-items:center;gap:6px;border-radius:20px;padding:3px 9px;font-size:11px;font-weight:700;white-space:nowrap}
.s-high{color:var(--red);background:var(--red-soft)}.s-med{color:var(--orange);background:var(--orange-soft)}.s-low{color:var(--green);background:var(--green-soft)}
.s-info{color:var(--blue);background:var(--blue-soft)}.s-pub{color:var(--muted);background:var(--track)}
.callout{border-left:3px solid var(--blue);background:var(--blue-soft);padding:12px 14px;border-radius:0 9px 9px 0;color:var(--ink);font-size:12px;margin-top:12px}
.summary-list{padding-left:18px;margin:8px 0 0}.summary-list li{margin:7px 0}
.small{font-size:11px}.muted{color:var(--muted)}.flag{font-size:12px;color:var(--muted)}
.steps{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}.step{border:1px solid var(--line);border-radius:10px;padding:13px;background:var(--surface)}
.step-num{font-size:10px;color:var(--blue);font-weight:800;letter-spacing:.08em}.step b{display:block;margin:4px 0;color:var(--navy);font-size:12px}
.step p{margin:0;color:var(--muted);font-size:11px}.step .num{margin-top:8px;font-size:12px;color:var(--ink);font-weight:600}
.tag{font-size:10px;font-weight:750;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}
dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:0}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin:14px 0;align-items:center}
.filters input,.filters select{border:1px solid var(--line);background:var(--surface);border-radius:8px;padding:9px 11px;color:var(--ink)}
.filters input{min-width:230px;flex:1}
.btn{border:1px solid var(--line);background:var(--surface);border-radius:8px;padding:8px 11px;color:var(--ink);cursor:pointer}.btn:hover{background:var(--head)}
.count{color:var(--muted);font-size:12px}
.table-wrap{overflow:auto;border:1px solid var(--line);border-radius:12px;background:var(--surface)}
table{border-collapse:collapse;width:100%;min-width:850px;font-size:12px}
th{text-align:left;background:var(--head);color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:.06em;padding:12px 13px;border-bottom:1px solid var(--line)}
td{padding:9px 13px 4px;vertical-align:top}tbody.fnd{border-bottom:1px solid var(--line)}tbody.fnd:last-child{border-bottom:0}
tbody.fnd:hover tr.main td{background:var(--head)}tbody[hidden]{display:none}
tr.sub td{padding:0 13px 8px}tr.sub details summary{cursor:pointer;color:var(--blue);font-size:12px;line-height:1.2}
.finding-id{font-weight:750;color:var(--blue);white-space:nowrap}
.value{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;color:var(--ink);overflow-wrap:anywhere;word-break:break-all}
td.value{min-width:170px;max-width:360px;overflow-wrap:break-word;word-break:normal}
.rule{font-family:ui-monospace,Consolas,monospace;font-size:11px;color:var(--muted);overflow-wrap:anywhere}
.ctx{font-family:ui-monospace,Consolas,monospace;font-size:12px;color:var(--muted);overflow-wrap:anywhere;margin:8px 0 4px;background:var(--head);border:1px solid var(--line);border-radius:7px;padding:8px}
.ctx mark{background:var(--mark);color:inherit;padding:0 2px;border-radius:3px}
.meta{font-size:12px;margin-top:6px;overflow-wrap:anywhere}.meta b{color:var(--muted);font-weight:600}
.res{margin:3px 0;overflow-wrap:anywhere}.where{color:var(--muted);font-size:11px;margin-left:16px}
.focus{color:var(--blue);font-weight:700}
details.pubgroup{margin-top:18px}details.pubgroup>summary{cursor:pointer;font-size:14px;font-weight:700;color:var(--navy);padding:8px 0}
.empty{color:var(--muted);padding:16px 0}
.prog{height:12px;border-radius:7px;background:var(--track);overflow:hidden;margin:8px 0}.prog i{display:block;height:100%;background:var(--c-ok)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px;margin-top:10px}
.tile{border:1px solid var(--line);border-radius:8px;padding:8px 12px}.tile b{display:block;font-size:1.2rem}.tile span{color:var(--muted);font-size:12px}
ul.limits{margin:10px 0 0;padding-left:20px}ul.limits li{margin:9px 0}.why{font-size:12px;color:var(--muted);margin-top:2px}
details.grp{margin:6px 0;border:1px solid var(--line);border-radius:9px;padding:6px 12px;background:var(--surface)}details.grp summary{cursor:pointer;font-size:12px}
ol.top{margin:0;padding:0;list-style:none;display:grid;gap:8px}ol.top li{display:flex;gap:8px;align-items:baseline;flex-wrap:wrap}
.footer{margin-top:30px;border-top:1px solid var(--line);padding-top:16px;color:var(--muted);font-size:11px;display:flex;justify-content:space-between;gap:14px;flex-wrap:wrap}
html{scroll-behavior:smooth}
@media(max-width:850px){.kpis{grid-template-columns:repeat(2,1fr)}.cols,.two{grid-template-columns:1fr}.steps{grid-template-columns:repeat(2,1fr)}}
@media(max-width:560px){.wrap{padding:16px 12px 40px}.hero{padding:22px 18px}h1{font-size:23px}.kpi-value{font-size:24px}.barrow{grid-template-columns:110px 1fr 28px}dl{grid-template-columns:1fr}dt{margin-top:6px}.hero-meta{gap:14px}}
@media print{body{background:#fff}.wrap{max-width:none;padding:0}.hero,.card{box-shadow:none}.filters,.btn,.nav{display:none}.section{break-inside:avoid}.table-wrap{overflow:visible}table{min-width:0;font-size:9px}tbody.fnd{break-inside:avoid}}
"""

_JS = """
(function(){
var q=document.getElementById('f-q'),c=document.getElementById('f-cat'),l=document.getElementById('f-conf'),v=document.getElementById('f-sev'),
n=document.getElementById('f-n'),items=document.querySelectorAll('tbody[data-cat]');
function run(){var t=q.value.toLowerCase().trim(),shown=0;
items.forEach(function(a){var ok=(!c.value||a.dataset.cat===c.value)&&(!l.value||a.dataset.conf===l.value)&&(!v.value||a.dataset.sev===v.value)&&
(!t||a.dataset.text.indexOf(t)!==-1);a.hidden=!ok;if(ok)shown++;});
document.querySelectorAll('details.pubgroup').forEach(function(d){if(t){d.open=!!d.querySelector('tbody[data-cat]:not([hidden])');}});
n.textContent=shown+' / '+items.length+' phát hiện';}
q.addEventListener('input',run);c.addEventListener('change',run);l.addEventListener('change',run);v.addEventListener('change',run);run();
function go(){var d=document.getElementById('chi-tiet');if(d){d.scrollIntoView();}}
document.querySelectorAll('[data-fsev]').forEach(function(b){b.addEventListener('click',function(){v.value=b.dataset.fsev;c.value='';l.value='';run();go();});});
document.querySelectorAll('[data-fcat]').forEach(function(b){b.addEventListener('click',function(){c.value=b.dataset.fcat;v.value='';l.value='';run();go();});});
var x=document.getElementById('f-clear');if(x){x.addEventListener('click',function(){q.value='';c.value='';v.value='';l.value='';run();});}
var p=document.getElementById('f-print');if(p){p.addEventListener('click',function(){window.print();});}
})();
"""


def _e(value: Any) -> str:
    return escape("" if value is None else str(value), quote=True)


def _fmt_int(value: Any) -> str:
    return f"{value:,}".replace(",", ".") if isinstance(value, int) and not isinstance(value, bool) else "—"


def _fmt_count(value: str) -> str:
    return _fmt_int(int(value)) if value.isdigit() else value


_DATA_PATH_GLOSS = {
    "$.text": "chữ hiển thị",
    "$.href": "địa chỉ liên kết (href)",
    "$.src": "địa chỉ ảnh/tệp nhúng (src)",
    "$.alt": "chú thích ảnh (alt)",
    "$.title": "tiêu đề/chú giải (title)",
    "$.content": "nội dung thẻ meta",
    "$.value": "giá trị ô nhập (value)",
    "$.action": "địa chỉ gửi biểu mẫu (action)",
}


def describe_data_path(path: str) -> str:
    """Đường dẫn trong khối nội dung → mô tả tiếng Việt; không biết thì giữ nguyên mã gốc."""
    if path in _DATA_PATH_GLOSS:
        return _DATA_PATH_GLOSS[path]
    if path.startswith("$.") and path[2:].replace("_", "").replace("-", "").isalnum():
        return f"thuộc tính {path[2:]}"
    return path


def describe_where(occ: Mapping[str, Any], file_type: str | None = None) -> str:
    """Vị trí trong tệp, viết ngắn gọn: nằm ở đâu trong tệp (không có số khối nội bộ)."""
    origin = str(occ.get("origin"))
    if origin == "url":
        return "trong địa chỉ URL"
    if origin == "file_name":
        return "trong tên tệp"
    if origin == "metadata":
        field = occ.get("target")
        return f"metadata ({field})" if field and field != "metadata" else "metadata của tệp"
    location = occ.get("location")
    parts: list[str] = []
    if isinstance(location, Mapping):
        if location.get("record_index") is not None:
            parts.append(f"hàng {location['record_index']}")
        if location.get("column_index") is not None:
            parts.append(f"cột {location['column_index']}")
        path = location.get("data_path")
        if isinstance(path, (list, tuple)):
            path = "/".join(str(p) for p in path)
        if path:
            path = str(path)
            if (file_type or "").lower() == "json" and path.startswith("$.value"):
                rest = path[len("$.value"):]
                parts.append(f"đường dẫn ${rest}" if rest else "giá trị JSON")
            elif (file_type or "").lower() == "json":
                parts.append(f"đường dẫn {path}")
            else:
                parts.append(describe_data_path(path))
    if parts:
        return ", ".join(parts)
    return "trong nội dung trang" if (file_type or "").lower() in {"html", "htm", "xhtml"} else "trong nội dung tệp"


def gloss_blocker(blocker: str) -> tuple[str, str]:
    """Tách ``mã:số`` thành (mô tả tiếng Việt hoặc mã gốc, số lượng)."""
    code, sep, tail = blocker.rpartition(":")
    if sep and tail.isdigit():
        return BLOCKER_GLOSS.get(code, code), tail
    return BLOCKER_GLOSS.get(blocker, blocker), ""


def _where_entries(f: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    """(nhãn tài nguyên, khối HTML từng tài nguyên kèm vị trí trong tệp)."""
    resources: Sequence[Mapping[str, Any]] = f.get("resources") or []
    by_id = {r.get("resource_id"): r for r in resources}
    per: dict[Any, list[str]] = {}
    for occ in f.get("occurrences") or []:
        resource = by_id.get(occ.get("resource_id")) or {}
        text = describe_where(occ, resource.get("file_type"))
        bucket = per.setdefault(occ.get("resource_id"), [])
        if text not in bucket:
            bucket.append(text)
    labels: list[str] = []
    entries: list[str] = []
    for resource in resources:
        label = resource_label(resource)
        labels.append(label)
        wheres = per.get(resource.get("resource_id"), [])
        html = f'<div class="res">{_e(label)}'
        if wheres:
            more = f" (+{len(wheres) - MAX_LOCATIONS_SHOWN} vị trí nữa)" if len(wheres) > MAX_LOCATIONS_SHOWN else ""
            html += f'<div class="where">→ {"; ".join(_e(w) for w in wheres[:MAX_LOCATIONS_SHOWN])}{_e(more)}</div>'
        entries.append(html + "</div>")
    return labels, entries


def _fmt_bytes(value: Any) -> str:
    if not isinstance(value, int) or isinstance(value, bool):
        return "—"
    if value >= 1_000_000_000:
        return f"{value / 1_000_000_000:.1f} GB"
    if value >= 1_000_000:
        return f"{value / 1_000_000:.1f} MB"
    return f"{value / 1_000:.0f} KB"


def _vn_time(value: Any) -> Any:
    """ISO UTC -> datetime GMT+7 (None nếu không đọc được)."""
    from datetime import datetime, timedelta, timezone

    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone(timedelta(hours=7)))


def format_run_time(started: Any, finished: Any) -> str:
    """Ví dụ: 20/11/2026 · 21:38–21:42 (GMT+7); cùng phút thì chỉ ghi một mốc."""
    start = _vn_time(started)
    if start is None:
        return "—"
    end = _vn_time(finished)
    text = f"{start:%d/%m/%Y} · {start:%H:%M}"
    if end is not None and f"{end:%d/%m/%Y %H:%M}" != f"{start:%d/%m/%Y %H:%M}":
        text += f"–{end:%H:%M}" if end.date() == start.date() else f" – {end:%d/%m/%Y %H:%M}"
    return text + " (GMT+7)"


def _blocker_count(blockers: Any, code: str) -> int | None:
    """Số đi kèm mã chặn dạng ``code:N`` (không có thì None)."""
    for item in blockers or []:
        text = str(item)
        if text.startswith(code + ":"):
            tail = text.split(":", 1)[1]
            return int(tail) if tail.isdigit() else None
    return None


def _fmt_seconds(value: Any) -> str:
    try:
        total = int(float(value))
    except (TypeError, ValueError):
        return "—"
    hours, rest = divmod(max(0, total), 3600)
    minutes, secs = divmod(rest, 60)
    return f"{hours} giờ {minutes:02d} phút {secs:02d} giây" if hours else f"{minutes} phút {secs:02d} giây"


def report_code(run: Mapping[str, Any]) -> str:
    run_id = str(run.get("run_id") or "")
    start = _vn_time(run.get("started_at"))
    tail = run_id.rsplit("-", 1)[-1][:8].upper() if run_id else "000"
    return f"OSINT-{start:%Y%m%d}-{tail}" if start else f"OSINT-{tail}"


PROBE_ABORT_TEXT = {
    "rate_limited": "máy chủ báo giới hạn tốc độ (429)",
    "blocked": "máy chủ liên tục từ chối (403/503), có thể đang chặn",
    "connection_failures": "nhiều lỗi kết nối liên tiếp",
    "stopped": "người dùng dừng",
    "time_limit": "hết thời gian",
}


def scan_rows(scan: Mapping[str, Any]) -> list[tuple[str, Any]]:
    """Các dòng cấu hình quét và kết quả quét hiển thị trong phần phạm vi."""
    cfg = scan.get("config") or {}
    res = scan.get("result") or {}
    rows: list[tuple[str, Any]] = []
    second = scan.get("second_pass") or {}
    if second:
        rows.append(
            (
                "Lượt tìm kiếm",
                "Lượt 2: tìm thêm trên "
                + ("toàn bộ kho dữ liệu của trang" if second.get("from_store") else "dữ liệu đã thu thập")
                + " (không tải lại từ web)",
            )
        )
        rows.append(("Yêu cầu riêng", "; ".join(str(line) for line in second.get("focus_lines") or []) or "—"))
    rows += [
        ("Trang web đã quét", cfg.get("url")),
        ("Chế độ quét", "Không giới hạn (vẫn có trần an toàn)" if cfg.get("unlimited") else "Giới hạn thận trọng"),
    ]
    if not cfg.get("unlimited"):
        rows += [
            ("Số trang tối đa", _fmt_int(cfg.get("max_pages"))),
            ("Độ sâu tối đa", cfg.get("max_depth")),
            ("Số tệp tải tối đa", _fmt_int(cfg.get("max_downloads"))),
        ]
    rows.append(("Giây giữa các yêu cầu", cfg.get("delay_seconds")))
    robots_status = cfg.get("robots_status")
    if robots_status == "missing":
        rows.append(("robots.txt", "Trang không có robots.txt (404): không có quy tắc hạn chế, quét với giới hạn thận trọng"))
    elif robots_status == "unreadable":
        rows.append(("robots.txt", "Không đọc được (đã thử lại một lần): quét tiếp với giới hạn thận trọng, không có quy tắc để tuân thủ"))
    else:
        rows.append(("Tuân thủ robots.txt", "Có" if cfg.get("robots_obeyed", True) else "Không"))
    if cfg.get("store_mode"):
        rows.append(
            (
                "Kho dữ liệu",
                ("Làm mới (tải lại cả URL đã có)" if cfg.get("refresh") else "Không tải lại URL đã có")
                + ("; chỉ phân tích phần mới" if cfg.get("store_mode") == "new" else "; phân tích cả dữ liệu đã có"),
            )
        )
    found, inside = res.get("urls_discovered"), res.get("internal_urls")
    rows.append(("URL đã khám phá (trong phạm vi)", f"{_fmt_int(found)} ({_fmt_int(inside)})"))
    rows.append(("Trang đã đọc", _fmt_int(res.get("pages_fetched"))))
    if res.get("max_depth_reached") is not None:
        rows.append(("Độ sâu thực tế đạt được", res.get("max_depth_reached")))
    if res.get("requests_sent") is not None:
        rows.append(("Số yêu cầu khi khám phá", _fmt_int(res.get("requests_sent"))))
    if res.get("discovery_seconds") is not None:
        rows.append(("Thời gian khám phá", _fmt_seconds(res.get("discovery_seconds"))))
    if cfg.get("max_discovery_seconds"):
        rows.append(("Thời gian khám phá tối đa đã đặt", _fmt_seconds(cfg.get("max_discovery_seconds"))))
    if res.get("selected_files") is not None:
        rows.append(("Số tệp đã chọn để tải", _fmt_int(res.get("selected_files"))))
    rows.append(("Tệp đã tải thành công", _fmt_int(res.get("succeeded"))))
    if res.get("reused_from_store"):
        rows.append(("Tệp lấy từ kho (không tải lại)", _fmt_int(res.get("reused_from_store"))))
    if res.get("skipped_in_store"):
        rows.append(("URL đã có trong kho, bỏ qua", _fmt_int(res.get("skipped_in_store"))))
    if res.get("robots_disallowed_urls") is not None:
        rows.append(("URL bị robots.txt cấm", _fmt_int(res.get("robots_disallowed_urls"))))
    if cfg.get("unlimited"):
        hit = [
            label
            for key, label in (
                ("request_budget_exhausted", "số yêu cầu"),
                ("url_budget_exhausted", "số URL"),
                ("size_limit_reached", "tổng dung lượng tải"),
            )
            if res.get(key) is True
        ]
        ceilings = (
            f"tối đa {_fmt_int(cfg.get('max_pages'))} trang, độ sâu {cfg.get('max_depth')}, {_fmt_int(cfg.get('max_downloads'))} tệp tải, "
            f"{_fmt_int(cfg.get('max_urls'))} URL, {_fmt_int(cfg.get('max_requests'))} yêu cầu, {_fmt_bytes(cfg.get('max_total_bytes'))} tổng dung lượng"
        )
        rows.append(("Trần an toàn", ("ĐÃ CHẠM trần " + ", ".join(hit) + " · " if hit else "Chưa chạm trần nào · ") + ceilings))
    probe = res.get("common_path_probe")
    if cfg.get("probe_common_paths"):
        if isinstance(probe, dict) and probe.get("skipped"):
            text = "Bật (dò chủ động) nhưng BỊ BỎ QUA vì khám phá đã bị " + ("hết thời gian" if probe.get("skipped") == "time_limit" else "dừng") + ": không có đường dẫn nào được thử"
        elif isinstance(probe, dict):
            text = (
                f"Bật (dò chủ động): thử {_fmt_int(probe.get('paths_tried'))} đường dẫn cố định không được trang nào nhắc tới, "
                f"{_fmt_int(probe.get('hits'))} truy cập được"
            )
            if probe.get("skipped_robots"):
                text += f"; bỏ qua {_fmt_int(probe.get('skipped_robots'))} đường dẫn do robots.txt cấm"
            if probe.get("aborted"):
                text += "; dò dừng sớm (" + PROBE_ABORT_TEXT.get(str(probe.get("aborted")), "không thử hết danh sách") + ")"
        else:
            text = "Bật (dò chủ động), nhưng không có kết quả dò được ghi lại"
        rows.append(("Dò đường dẫn nhạy cảm phổ biến", text))
    return rows


def _probe_block(scan: Mapping[str, Any]) -> str:
    """P60: đường dẫn nhạy cảm tìm thấy nhờ dò chủ động (không trang nào liên kết tới)."""
    probe = (scan.get("result") or {}).get("common_path_probe")
    if not isinstance(probe, dict) or not probe.get("hits"):
        return ""
    urls = [str(u) for u in probe.get("hit_urls") or []]
    hits = int(probe.get("hits") or 0)
    listed = "".join(f'<div class="res">{_e(u)}</div>' for u in urls)
    more = f'<div class="flag">… và {hits - len(urls)} URL khác</div>' if hits > len(urls) else ""
    return (
        f"<details open><summary>{_e(_fmt_int(hits))} đường dẫn nhạy cảm tìm thấy nhờ dò chủ động</summary>"
        '<p class="flag">Không trang nào liên kết tới các URL này; công cụ thử một danh sách cố định các đường dẫn phổ biến '
        "(tệp cấu hình, sao lưu, kho mã nguồn…) và chỉ ghi nhận URL trả về nội dung đúng loại, không phải trang lỗi mềm. "
        "Nội dung các URL này (nếu thuộc loại được hỗ trợ) vẫn được quét như mọi tệp khác; kết quả nằm trong danh sách phát hiện.</p>"
        f"{listed}{more}</details>"
    )


def scan_info_block(scan: Mapping[str, Any]) -> str:
    """Thông tin bổ sung, KHÔNG phải phát hiện bảo mật: URL bị robots.txt cấm nhưng vẫn truy cập được; kết quả dò đường dẫn."""
    res = scan.get("result") or {}
    count = res.get("disallowed_but_accessible")
    probe_html = _probe_block(scan)
    if not count:
        return (
            '<h3 style="margin:14px 0 6px">Thông tin bổ sung</h3>' + probe_html if probe_html else ""
        )
    urls = [str(u) for u in res.get("robots_accessible_urls") or []]
    listed = "".join(f'<div class="res">{_e(u)}</div>' for u in urls)
    more = f'<div class="flag">… và {count - len(urls)} URL khác</div>' if count > len(urls) else ""
    return (
        '<h3 style="margin:14px 0 6px">Thông tin bổ sung (không phải phát hiện bảo mật)</h3>'
        f"<details><summary>{_e(_fmt_int(count))} URL bị robots.txt cấm nhưng vẫn truy cập được</summary>"
        '<p class="flag">robots.txt chỉ hướng dẫn công cụ thu thập, không phải cơ chế bảo vệ; truy cập được (mã 200) là bình thường. '
        "Công cụ chỉ ghi nhận để tham khảo, không tải nội dung các URL này và không tính vào danh sách phát hiện.</p>"
        f"{listed}{more}</details>"
        + probe_html
    )


def scan_limit_notes(scan: Mapping[str, Any]) -> list[str]:
    """Ghi chú giới hạn do cách quét (dừng theo yêu cầu, hết giờ, chạm trần), theo ``scan.result``."""
    res = scan.get("result") or {}
    return [BLOCKER_GLOSS[code] for key, code in SCAN_BLOCKER_FLAGS if res.get(key) is True]


def scan_limit_extra_notes(scan: Mapping[str, Any], blockers: Sequence[Any]) -> list[str]:
    """Ghi chú giới hạn chưa nằm trong danh sách mã chặn (báo cáo dựng trước P58 không ghi chúng thành mã chặn)."""
    res = scan.get("result") or {}
    have = {str(item) for item in blockers}
    return [BLOCKER_GLOSS[code] for key, code in SCAN_BLOCKER_FLAGS if res.get(key) is True and code not in have]




# ----------------------------------------------------------------------------- lý do giới hạn (P48)

BLOCKER_WHY = {
    "collection_structure_errors": "Một số bản ghi của bước Thu thập không đúng cấu trúc nên công cụ không dùng được chúng.",
    "collection_not_attempted": (
        "Tệp có trong danh sách khám phá nhưng bước Thu thập không thử tải (ví dụ đã đạt giới hạn số tệp, người dùng "
        "dừng, ngoài phạm vi hoặc bị robots.txt chặn). Lý do từng tệp có ở bảng bên dưới."
    ),
    "content_not_collected": (
        "Công cụ biết URL nhưng không có nội dung để đọc: loại nội dung không được hỗ trợ, tệp quá lớn, bị robots.txt "
        "chặn hoặc tải lỗi. Các tệp này chỉ được kiểm tra theo URL và tên tệp."
    ),
    "processing_not_success": (
        "Tệp đã tải nhưng bước Xử lý không trích xuất trọn vẹn (tệp hỏng, bị mã hoá, định dạng không đọc được "
        "hoặc quá lớn). Nội dung có thể thiếu một phần."
    ),
    "processing_missing": "Bước Xử lý không trả kết quả cho tài nguyên này nên không có nội dung để quét.",
    "processing_batch_errors": "Bước Xử lý gặp lỗi ở mức cả lô nên một số tài nguyên có thể thiếu nội dung.",
    "outcomes_write_failed": "Một số file kết quả quét không ghi được, nên báo cáo có thể thiếu các kết quả đó.",
    "engine:incomplete_results": (
        "Rule cần đọc nội dung nhưng tài nguyên không có nội dung hoặc chỉ có một phần, nên kết quả “không khớp” của "
        "Rule đó không có nghĩa là không có."
    ),
    "engine:coverage_partial": "Chỉ trích xuất được một phần nội dung (ví dụ vài trang PDF đọc lỗi hoặc bảng tính bị cắt).",
    "engine:coverage_not_scanned": (
        "Không có nội dung để quét: chưa tải, không trích được văn bản, hoặc là ảnh/PDF quét cần OCR mà máy chưa có OCR."
    ),
}

_COLLECTION_REASON_VI = {
    "out_of_scope": "URL nằm ngoài phạm vi quét (khác host hoặc cổng) nên không tải.",
    "robots_blocked": "robots.txt không cho phép tải; công cụ tuân thủ nên không tải nội dung.",
    "robots_unknown": "Không xác định được robots.txt của trang nên không tải.",
    "download_limit": "Đã đạt giới hạn số tệp tải của lần quét.",
    "size_limit": "Đã chạm trần tổng dung lượng tải nên không tải tệp này (chỉ quét theo URL/tên tệp).",
    "stopped_by_user": "Người dùng dừng bước tải trước khi tải tệp này (chỉ quét theo URL/tên tệp).",
    "not_selected": "Không được chọn để tải (loại tệp chưa hỗ trợ hoặc bị bỏ chọn); chỉ quét theo URL/tên tệp.",
    "file_timeout": "Tệp tải quá lâu (vượt thời gian tối đa cho một tệp) nên bị bỏ.",
    "too_large": "Tệp vượt giới hạn dung lượng nên không tải.",
    "request_error": "Lỗi kết nối khi tải tệp.",
    "storage_error": "Lỗi khi lưu tệp tải về.",
    "other": "Tải không thành công (lý do khác).",
}
_COVERAGE_REASON_VI = {
    "content_not_collected": "Nội dung chưa được tải.",
    "no_content_units": "Không trích xuất được văn bản (ví dụ PDF ảnh cần OCR).",
    "collection_structure_invalid": "Bản ghi Collection sai cấu trúc.",
    "resource_validation_failed": "Bản ghi tài nguyên không hợp lệ.",
}


def describe_collection_reason(why: Mapping[str, Any]) -> str:
    code = str(why.get("code"))
    detail = why.get("detail")
    if code == "unsupported_content_type":
        shown = str(detail) if detail and detail != "unknown" else "không rõ"
        return (
            f"Máy chủ trả loại nội dung “{shown}” mà công cụ không trích xuất được; nội dung không được tải, "
            "chỉ quét theo URL và tên tệp."
        )
    if code == "http_error":
        return f"Máy chủ trả mã HTTP {detail}." if detail else "Máy chủ trả mã lỗi HTTP."
    return _COLLECTION_REASON_VI.get(code, _COLLECTION_REASON_VI["other"])


def _describe_codes(codes: Sequence[Any]) -> str:
    parts: list[str] = []
    for raw in codes:
        code = str(raw)
        if code in _COVERAGE_REASON_VI:
            parts.append(_COVERAGE_REASON_VI[code])
        elif code.startswith("processing:"):
            parts.append(f"Xử lý ở trạng thái “{code[11:]}”.")
        elif code.startswith("extraction:"):
            parts.append(f"Trích xuất ở trạng thái “{code[11:]}”.")
        elif code.startswith("error:"):
            parts.append(f"Lỗi {code[6:]}.")
        elif code.startswith("collection_status:"):
            parts.append(f"Bước Thu thập ghi trạng thái “{code[18:]}”.")
        elif code.startswith("storage_path:"):
            parts.append("Không tìm thấy tệp đã tải trên đĩa.")
        else:
            parts.append(code)
    return " ".join(dict.fromkeys(parts))


def describe_issue(issue: Mapping[str, Any]) -> str:
    """Lý do (tiếng Việt) một tài nguyên chưa được quét đầy đủ."""
    why = issue.get("collection")
    if isinstance(why, Mapping) and why.get("code"):
        return describe_collection_reason(why)
    if issue.get("kind") == "processing":
        text = f"Xử lý ở trạng thái “{issue.get('processing')}”, trích xuất ở trạng thái “{issue.get('extraction')}”."
        codes = [str(c) for c in issue.get("error_codes") or []]
        return text + (f" Mã lỗi: {', '.join(codes)}." if codes else "")
    text = _describe_codes(issue.get("reasons") or [])
    return text or "Không rõ lý do."


MAX_ISSUE_GROUPS = 12
MAX_URLS_PER_GROUP = 12


def issues_html(coverage: Mapping[str, Any]) -> str:
    """Bảng lý do theo tài nguyên: nhóm theo lý do, mỗi nhóm có danh sách URL (rút gọn)."""
    issues: Sequence[Mapping[str, Any]] = coverage.get("resource_issues") or []
    if not issues:
        return ""
    groups: dict[str, list[str]] = {}
    for issue in issues:
        groups.setdefault(describe_issue(issue), []).append(str(issue.get("url") or ""))
    ordered = sorted(groups.items(), key=lambda kv: -len(kv[1]))
    body = ""
    for reason, urls in ordered[:MAX_ISSUE_GROUPS]:
        listed = "".join(f'<div class="res">{_e(u)}</div>' for u in urls[:MAX_URLS_PER_GROUP])
        more = f'<div class="flag">… và {len(urls) - MAX_URLS_PER_GROUP} tài nguyên khác</div>' if len(urls) > MAX_URLS_PER_GROUP else ""
        body += f"<details class=\"grp\"><summary><b>{_e(reason)}</b> ({_e(_fmt_int(len(urls)))} tài nguyên)</summary>{listed}{more}</details>"
    hidden = len(ordered) - MAX_ISSUE_GROUPS
    if hidden > 0:
        body += f'<p class="flag">… và {hidden} nhóm lý do khác.</p>'
    total = coverage.get("resource_issues_total")
    cut = ""
    if isinstance(total, int) and total > len(issues):
        cut = f'<p class="flag">Danh sách rút gọn: hiển thị {_e(_fmt_int(len(issues)))} / {_e(_fmt_int(total))} tài nguyên.</p>'
    return f'<h3 style="margin:16px 0 6px">Lý do theo tài nguyên</h3>{body}{cut}'


# ----------------------------------------------------------------------------- phát hiện


def _finding_detail_html(f: Mapping[str, Any]) -> tuple[str, list[str]]:
    labels, entries = _where_entries(f)
    shown = "".join(entries[:MAX_RESOURCES_SHOWN])
    if len(entries) > MAX_RESOURCES_SHOWN:
        shown += (
            f"<details><summary>+{len(entries) - MAX_RESOURCES_SHOWN} tệp nữa</summary>"
            f'{"".join(entries[MAX_RESOURCES_SHOWN:])}</details>'
        )
    return shown, labels


def _finding_html(f: Mapping[str, Any], *, public: bool = False) -> str:
    shown, labels = _finding_detail_html(f)
    also = f.get("also_matched") or []
    sev = str(f.get("severity", "low"))
    conf = str(f.get("confidence"))
    flags = ""
    if also:
        flags += f"<div class=\"small muted\">cũng khớp: {_e(', '.join(also))}</div>"
    if ".focus_" in str(f.get("rule_id")):
        flags += '<div class="small focus">Yêu cầu riêng</div>'
    if f.get("unvalidated"):
        flags += '<div class="small muted">chưa kiểm tra được bằng validator</div>'
    text = " ".join([str(f.get("value_display")), str(f.get("rule_id")), *labels]).lower()
    fid = _e(f.get("finding_id"))
    first = _e(labels[0]) if labels else "—"
    extra = f'<div class="small muted">+{len(labels) - 1} tệp khác</div>' if len(labels) > 1 else ""
    if public:
        cells = (
            f'<td class="finding-id">{fid}</td><td><b>{_e(f.get("category_name"))}</b><div class="rule">{_e(f.get("rule_id"))}</div>{flags}</td>'
            f'<td class="value">{_e(f.get("value_display"))}</td><td class="src">{first}{extra}</td>'
        )
        span = 4
    else:
        cells = (
            f'<td class="finding-id">{fid}</td><td><b>{_e(f.get("category_name"))}</b><div class="rule">{_e(f.get("rule_id"))}</div>{flags}</td>'
            f'<td class="value">{_e(f.get("value_display"))}</td>'
            f'<td><span class="status s-{"med" if sev == "medium" else sev}">{_e(SEVERITY_LABELS.get(sev, sev))}</span></td>'
            f'<td><span class="status s-info">{_e(CONFIDENCE_LABELS.get(conf, conf))}</span></td>'
            f'<td class="src">{first}{extra}</td>'
        )
        span = 6
    return (
        f'<tbody class="fnd{" pub" if public else ""}" id="{fid}" data-cat="{_e(f.get("category_id"))}" data-conf="{_e(conf)}"'
        f' data-sev="{_e(sev)}" data-text="{_e(text)}"><tr class="main">{cells}</tr>'
        f'<tr class="sub"><td colspan="{span}"><details><summary>Chi tiết và nơi tìm thấy</summary>'
        f'<div class="ctx">…{_e(f.get("context_before"))}<mark>{_e(f.get("value_display"))}</mark>{_e(f.get("context_after"))}…</div>'
        f'<div class="meta"><b>Mức nghiêm trọng:</b> {_e(SEVERITY_LABELS.get(sev, sev))} · '
        f'<b>Độ chắc chắn của mẫu:</b> {_e(CONFIDENCE_LABELS.get(conf, conf))}</div>'
        f'<div class="meta"><b>Tìm thấy ở ({len(labels)} tệp):</b>{shown}</div></details></td></tr></tbody>'
    )


SEV_ORDER = ("high", "medium", "low")
_SEV_RANK = {"high": 3, "medium": 2, "low": 1}
CONFIDENCE_RANK_HTML = {"high": 3, "medium": 2, "low": 1}
_SEV_FILL = {"high": "red", "medium": "orange", "low": "green"}


def _pct(part: int, whole: int) -> float:
    return round(100.0 * part / whole, 1) if whole else 0.0


def _int_or_none(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _insights(exposure: Sequence[Mapping[str, Any]], public: Sequence[Mapping[str, Any]], names: Mapping[str, str],
              stats: Mapping[str, Any], fully: Any) -> str:
    """Tóm tắt kết quả: chỉ nêu số liệu có trong dữ liệu, không khuyến nghị."""
    total = len(exposure)
    if not total:
        first = "Không có mục nào được xếp vào nghi lộ lọt trong phạm vi đã quét."
    else:
        sev = {k: sum(1 for f in exposure if f.get("severity", "low") == k) for k in SEV_ORDER}
        exposure_resources = len({r.get("resource_id") for f in exposure for r in (f.get("resources") or []) if isinstance(r, Mapping)})
        first = (
            f"Công cụ ghi nhận {_fmt_int(total)} phát hiện nghi lộ lọt, xuất hiện trong {_fmt_int(exposure_resources)} tài nguyên "
            f"(mức cao {sev['high']}, trung bình {sev['medium']}, thấp {sev['low']})."
        )
    items = [first]
    cats: dict[str, int] = {}
    for f in exposure:
        cats[str(f.get("category_id"))] = cats.get(str(f.get("category_id")), 0) + 1
    if cats:
        top = sorted(cats.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
        items.append("Nhóm có nhiều phát hiện nhất: " + "; ".join(f"{names.get(c, c)} ({n})" for c, n in top) + ".")
    secrets = cats.get("credentials_secrets", 0)
    if secrets:
        items.append(
            f"Nhóm Credentials &amp; Secrets (khoá, mật khẩu, token) có {secrets} phát hiện; đây là nhóm có mức nghiêm trọng cao nhất theo loại dữ liệu."
        )
    if public:
        items.append(
            f"{_fmt_int(len(public))} mục thông tin công khai (liên hệ, tên miền, mã số thuế, danh sách người có chức danh) được tách riêng, không tính vào nghi lộ lọt."
        )
    items.append(
        "Lần quét đã đầy đủ theo các điều kiện công cụ kiểm tra."
        if fully
        else "Lần quét chưa đầy đủ: “không thấy phát hiện” không có nghĩa là “sạch” (xem mục Giới hạn và độ bao phủ)."
    )
    return "".join(f"<li>{i if i.startswith('Nhóm Credentials') else _e(i)}</li>" for i in items)


def _bars(rows: Sequence[tuple[str, int, str, str]], biggest: int) -> str:
    out = ""
    for label, count, fill, attr in rows:
        inner = (
            f'<span class="bname">{_e(label)}</span><span class="track"><span class="fill {fill}" style="display:block;width:{_pct(count, biggest)}%"></span></span>'
            f'<span class="bnum">{count}</span>'
        )
        out += f'<button type="button" class="barrow" {attr}>{inner}</button>' if attr else f'<div class="barrow">{inner}</div>'
    return out


def overview_html(
    exposure: Sequence[Mapping[str, Any]],
    public: Sequence[Mapping[str, Any]],
    names: Mapping[str, str],
    stats: Mapping[str, Any],
    collection: Mapping[str, Any],
    scan: Mapping[str, Any] | None,
    fully: Any,
    resources_scanned: Any,
    not_attempted: int | None = None,
) -> str:
    total = len(exposure)
    sev_counts = {k: sum(1 for f in exposure if f.get("severity", "low") == k) for k in SEV_ORDER}
    conf_counts = {k: sum(1 for f in exposure if f.get("confidence") == k) for k in SEV_ORDER}
    discovered = _int_or_none(((scan or {}).get("result") or {}).get("urls_discovered"))
    if discovered is None:
        discovered = _int_or_none(resources_scanned)
    eligible, url_only = _int_or_none(collection.get("eligible")), _int_or_none(collection.get("url_only"))
    kpis = (
        '<div class="grid kpis">'
        f'<div class="card"><div class="kpi-label">URL đã khám phá</div><div class="kpi-value">{_fmt_int(discovered)}</div>'
        '<div class="kpi-foot">Mới biết địa chỉ (chưa chắc đã tải)</div><div class="kpi-accent blue"></div></div>'
        f'<div class="card"><div class="kpi-label">Đã quét nội dung</div><div class="kpi-value">{_fmt_int(eligible)}</div>'
        f'<div class="kpi-foot">Đã tải và đọc bên trong · {_fmt_int(url_only)} chỉ quét tên/URL (không tải nội dung)</div><div class="kpi-accent green"></div></div>'
        f'<div class="card"><div class="kpi-label">Tài nguyên có phát hiện</div><div class="kpi-value">{_fmt_int(stats.get("resources_with_findings"))}</div>'
        '<div class="kpi-foot">Có ít nhất một phát hiện, kể cả thông tin công khai (không phải số nghi lộ lọt)</div><div class="kpi-accent orange"></div></div>'
        f'<div class="card"><div class="kpi-label">Nghi lộ lọt (xem trước)</div><div class="kpi-value">{_fmt_int(total)}</div>'
        f'<div class="kpi-foot">{sev_counts["high"]} cao · {sev_counts["medium"]} trung bình · {sev_counts["low"]} thấp</div><div class="kpi-accent red"></div></div>'
        "</div>"
    )
    if not_attempted:
        kpis += (
            f'<p class="small muted" style="margin:8px 0 0">Chưa xử lý: {_fmt_int(not_attempted)} URL trong phạm vi chưa được thử tải '
            "(ví dụ do dừng, hết giới hạn, bị robots.txt chặn); lý do từng tệp có ở mục Giới hạn và độ bao phủ.</p>"
        )
    sev_rows = [(SEVERITY_LABELS[k], sev_counts[k], _SEV_FILL[k], f'data-fsev="{k}"') for k in SEV_ORDER]
    conf_rows = [(CONFIDENCE_LABELS[k], conf_counts[k], {"high": "green", "medium": "", "low": "orange"}[k], "") for k in SEV_ORDER]
    cats: dict[str, list[Mapping[str, Any]]] = {}
    for f in exposure:
        cats.setdefault(str(f.get("category_id")), []).append(f)
    ordered = sorted(cats.items(), key=lambda kv: (-max(_SEV_RANK.get(str(f.get("severity", "low")), 1) for f in kv[1]), -len(kv[1])))
    biggest = max((len(v) for _, v in ordered), default=1)
    cat_rows = []
    for cid, items in ordered:
        top = max((str(f.get("severity", "low")) for f in items), key=lambda x: _SEV_RANK.get(x, 1))
        cat_rows.append((names.get(cid, cid), len(items), _SEV_FILL.get(top, ""), f'data-fcat="{_e(cid)}"'))
    ranked = sorted(
        exposure,
        key=lambda f: (-_SEV_RANK.get(str(f.get("severity", "low")), 1), -CONFIDENCE_RANK_HTML.get(str(f.get("confidence")), 1)),
    )[:5]
    top_items = "".join(
        f'<li><span class="status s-{"med" if str(f.get("severity", "low")) == "medium" else _e(f.get("severity", "low"))}">'
        f'{_e(SEVERITY_LABELS.get(str(f.get("severity", "low")), ""))}</span>'
        f'<a href="#{_e(f.get("finding_id"))}">{_e(f.get("finding_id"))}</a>'
        f'<span class="value">{_e(str(f.get("value_display"))[:70])}</span><span class="rule">{_e(f.get("rule_id"))}</span></li>'
        for f in ranked
    )
    per_resource: dict[str, int] = {}
    for f in exposure:
        for r in f.get("resources") or []:
            per_resource[resource_label(r)] = per_resource.get(resource_label(r), 0) + 1
    busiest = sorted(per_resource.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
    top_n = max((n for _, n in busiest), default=1)
    res_rows = _bars([(label, n, "", "") for label, n in busiest], top_n)
    return (
        kpis
        + '<div class="grid cols" style="margin-top:14px"><div class="card"><div class="panel-title">Tóm tắt kết quả</div>'
        f'<ul class="summary-list">{_insights(exposure, public, names, stats, fully)}</ul></div>'
        '<div class="card"><div class="panel-title">Phân bố theo mức nghiêm trọng</div>'
        f'{_bars(sev_rows, max(sev_counts.values(), default=1) or 1)}'
        '<div class="callout">Mức theo loại dữ liệu nếu đúng là lộ lọt; không phản ánh độ chắc chắn của kết quả. Bấm một dòng để lọc danh sách.</div></div></div>'
        '<div class="grid two" style="margin-top:14px"><div class="card"><div class="panel-title">Độ chắc chắn của mẫu (nghi lộ lọt)</div>'
        f'{_bars(conf_rows, max(conf_counts.values(), default=1) or 1)}'
        '<p class="small muted">Cho biết mẫu của Rule khớp đáng tin đến đâu, không phải độ thật hay mức nguy hiểm của dữ liệu.</p></div>'
        '<div class="card"><div class="panel-title">Nghi lộ lọt theo danh mục</div>'
        + (_bars(cat_rows, biggest) or '<p class="empty" style="padding:0">Không có mục nào.</p>')
        + '<p class="small muted">Màu thanh theo mức nghiêm trọng cao nhất trong nhóm; bấm một dòng để xem chi tiết.</p></div></div>'
        '<div class="grid two" style="margin-top:14px"><div class="card"><div class="panel-title">Nên xem trước</div>'
        + (f'<ol class="top">{top_items}</ol>' if top_items else '<p class="empty" style="padding:0">Chưa có mục nào cần xem trước.</p>')
        + '</div><div class="card"><div class="panel-title">Tệp có nhiều phát hiện nhất</div>'
        + (res_rows or '<p class="empty" style="padding:0">Không có.</p>')
        + "</div></div>"
    )


def method_html(scan: Mapping[str, Any] | None, coverage: Mapping[str, Any], stats: Mapping[str, Any], run: Mapping[str, Any]) -> str:
    res = (scan or {}).get("result") or {}
    col = coverage.get("collection") or {}
    nums: list[str] = []
    if scan:
        nums.append(f"{_fmt_int(res.get('urls_discovered'))} URL · {_fmt_int(res.get('pages_fetched'))} trang đã đọc")
        reused = res.get("reused_from_store")
        nums.append(
            f"{_fmt_int(res.get('succeeded'))} tệp tải thành công" + (f" · {_fmt_int(reused)} lấy từ kho" if reused else "")
        )
    else:
        nums += ["", ""]
    nums.append(f"{_fmt_int(col.get('eligible'))} tài nguyên được trích xuất nội dung · {_fmt_int(col.get('url_only'))} chỉ quét URL/tên")
    nums.append(
        f"{_fmt_int(run.get('rules_total'))} Rule · {_fmt_int(coverage.get('results_total'))} lượt đánh giá · "
        f"{_fmt_int(stats.get('evidence_total'))} bằng chứng → {_fmt_int(stats.get('findings'))} phát hiện"
    )
    steps = [
        ("01 · KHÁM PHÁ", "Khám phá tài nguyên", "Đọc robots.txt, sitemap và liên kết nội bộ để lập danh sách URL trong phạm vi."),
        ("02 · THU THẬP", "Thu thập dữ liệu", "Tải các tệp thuộc loại được hỗ trợ, tuần tự, có giãn cách giữa các yêu cầu."),
        ("03 · XỬ LÝ", "Trích xuất nội dung", "Chuẩn hoá và trích văn bản/metadata từ HTML, PDF, DOCX, XLSX, JSON, CSV, TXT."),
        ("04 · PHÁT HIỆN", "Áp dụng Rule và gộp", "Khớp Rule, gộp trùng, gán mức nghiêm trọng và độ chắc chắn của mẫu."),
    ]
    cards = "".join(
        f'<div class="step"><div class="step-num">{_e(a)}</div><b>{_e(b)}</b><p>{_e(c)}</p>'
        + (f'<div class="num">{_e(n)}</div>' if n else "")
        + "</div>"
        for (a, b, c), n in zip(steps, nums)
    )
    return (
        f'<div class="steps">{cards}</div>'
        '<div class="card" style="margin-top:12px"><div class="grid two">'
        '<div><div class="tag">Trong phạm vi</div><p style="margin:5px 0 0">Một trang web mục tiêu (cùng giao thức, tên miền và cổng); '
        "trang HTML và tệp PDF, DOCX, XLSX, JSON, CSV, TXT công khai; tuân thủ robots.txt.</p></div>"
        '<div><div class="tag">Ngoài phạm vi</div><p style="margin:5px 0 0">Đăng nhập, gửi biểu mẫu, khai thác lỗ hổng, thử dùng khoá hay mật khẩu '
        "tìm được. Nội dung URL bị robots.txt cấm không được tải về hay lưu; công cụ chỉ gửi tối đa một yêu cầu kiểm tra xem URL đó có truy cập được không.</p></div>"
        "</div></div>"
    )


def limits_html(coverage: Mapping[str, Any], stats: Mapping[str, Any], scan: Mapping[str, Any] | None) -> str:
    fully = coverage.get("run_fully_scanned")
    blockers = coverage.get("run_blockers") or []
    by_reason = coverage.get("incomplete_by_reason") or {}
    items = []
    for blocker in blockers:
        text, count = gloss_blocker(str(blocker))
        code = str(blocker).rpartition(":")[0] if count else str(blocker)
        unit = BLOCKER_UNITS.get(code, "")
        shown_count = f" ({_e(_fmt_count(count))}{f' {_e(unit)}' if unit else ''})" if count else ""
        why = BLOCKER_WHY.get(code)
        extra = ""
        if code == "engine:incomplete_results" and by_reason:
            parts = "; ".join(
                f"{_fmt_int(n)} vì {_describe_codes([r]).rstrip('.').lower() or r}" for r, n in sorted(by_reason.items(), key=lambda kv: -kv[1])
            )
            extra = f" Cụ thể: {_e(parts)}."
        items.append(
            f"<li><b>{_e(text)}{shown_count}</b>"
            + (f'<div class="why">Vì sao: {_e(why)}{extra}</div>' if why else "")
            + "</li>"
        )
    dropped = stats.get("dropped_own_host_ip")
    if isinstance(dropped, int) and dropped > 0:
        items.append(
            f"<li><b>Không liệt kê {dropped} bằng chứng IP trùng với địa chỉ máy chủ đang được quét (nằm trong URL).</b>"
            '<div class="why">Vì sao: đó là địa chỉ của chính mục tiêu, không phải dữ liệu bị lộ.</div></li>'
        )
    if scan:
        for note in scan_limit_extra_notes(scan, blockers):
            items.append(f"<li><b>{_e(note)}</b></li>")
    limits = f'<ul class="limits">{"".join(items)}</ul>' if items else ""
    scan_line = (
        "Lần quét này đã quét đầy đủ theo các điều kiện công cụ kiểm tra."
        if fully
        else "Lần quét này <b>chưa đầy đủ</b>; các giới hạn nêu bên dưới."
    )
    col = coverage.get("collection") or {}
    scanned, url_only = col.get("eligible"), col.get("url_only")
    done = scanned if isinstance(scanned, int) and not isinstance(scanned, bool) else 0
    only = url_only if isinstance(url_only, int) and not isinstance(url_only, bool) else 0
    cover = (
        f'<div class="prog" role="img" aria-label="Tỷ lệ đã quét nội dung"><i style="width:{_pct(done, done + only)}%"></i></div>'
        f'<span class="flag">{_fmt_int(done)} tài nguyên đã quét nội dung, {_fmt_int(only)} chỉ quét tên/URL ({_pct(done, done + only)}% có nội dung)</span>'
        '<div class="tiles">'
        f'<div class="tile"><b>{_fmt_int(stats.get("resources_with_findings"))}</b><span>Tài nguyên có phát hiện</span></div>'
        f'<div class="tile"><b>{_fmt_int(scanned)}</b><span>Đã quét nội dung</span></div>'
        f'<div class="tile"><b>{_fmt_int(url_only)}</b><span>Chỉ quét tên/URL (chưa tải nội dung)</span></div>'
        f'<div class="tile"><b>{_fmt_int(stats.get("evidence_total"))}</b><span>Bằng chứng thô trước gộp</span></div></div>'
    )
    return (
        f'<div class="card"><div class="panel-title">Mức bao phủ</div>{cover}</div>'
        f'<div class="card" style="margin-top:14px"><p style="margin:0">{scan_line} '
        "“Không thấy phát hiện” không có nghĩa là “sạch”: phần chưa quét được không có trong danh sách.</p>"
        f"{limits}{issues_html(coverage)}"
        '<div class="callout">Tài nguyên chưa thu thập hoặc chưa xử lý đầy đủ là khoảng trống kiểm tra, không phải kết quả âm tính.</div></div>'
    )


def render_html(document: Mapping[str, Any], *, nonce: str) -> str:
    """Dựng HTML từ tài liệu ``findings.json``. ``nonce`` phải là chuỗi base64/hex ngẫu nhiên cho mỗi báo cáo."""
    if not isinstance(nonce, str) or not nonce.isalnum():
        raise ValueError("nonce must be a non-empty alphanumeric string")
    run = document.get("run") or {}
    cover = document.get("coverage") or {}
    stats = document.get("stats") or {}
    findings: Sequence[Mapping[str, Any]] = document.get("findings") or []
    scan = document.get("scan") if isinstance(document.get("scan"), Mapping) else None
    cfg = (scan or {}).get("config") or {}

    exposure = [f for f in findings if f.get("tier", "exposure") != "public_info"]
    public = [f for f in findings if f.get("tier") == "public_info"]
    names: dict[str, str] = {}
    for f in findings:
        names.setdefault(str(f.get("category_id")), str(f.get("category_name")))
    all_cats: dict[str, int] = {}
    for f in findings:
        all_cats[str(f.get("category_id"))] = all_cats.get(str(f.get("category_id")), 0) + 1
    options = "".join(f'<option value="{_e(c)}">{_e(names[c])} ({n})</option>' for c, n in all_cats.items())

    ordered = sorted(exposure, key=lambda f: -_SEV_RANK.get(str(f.get("severity", "low")), 1))
    if exposure:
        exposure_html = (
            '<div class="table-wrap"><table class="ftable"><thead><tr><th>ID</th><th>Loại phát hiện</th><th>Giá trị</th>'
            "<th>Mức nghiêm trọng</th><th>Độ chắc chắn</th><th>Nguồn</th></tr></thead>"
            + "".join(_finding_html(f) for f in ordered)
            + "</table></div>"
        )
    else:
        exposure_html = (
            '<p class="empty">Không có mục nào được xếp vào “nghi lộ lọt” trong phạm vi đã quét. '
            "Điều này không có nghĩa là không có lộ lọt: xem phần giới hạn ở dưới.</p>"
        )
    public_html = ""
    if public:
        public_html = (
            '<details class="pubgroup"><summary>Thông tin công khai (tham khảo): '
            f"{len(public)} mục</summary>"
            '<p class="flag">Các mục này (email, điện thoại, tên miền, mã số thuế, họ tên/ngày sinh/quê quán kèm nhãn) nằm trong nội dung nhìn thấy của '
            "trang web, thường được công khai có chủ đích như thông tin liên hệ và liên kết. Công cụ không xếp chúng "
            "vào nghi lộ lọt; chúng được giữ lại để tham khảo. Cùng loại thông tin ở vị trí bất thường (trong tệp tài "
            "liệu, URL, metadata) sẽ được đưa lên nhóm nghi lộ lọt.</p>"
            '<div class="table-wrap"><table class="ftable"><thead><tr><th>ID</th><th>Loại</th><th>Giá trị</th><th>Nguồn</th></tr></thead>'
            + "".join(_finding_html(f, public=True) for f in public)
            + "</table></div></details>"
        )
    if not findings:
        exposure_html = '<p class="empty">Công cụ không ghi nhận phát hiện nào trong phạm vi đã quét.</p>'

    scan_url = cfg.get("url")
    target = scan_url or run.get("target") or "nội bộ"
    mode = (
        "Không giới hạn (vẫn có trần an toàn)" if cfg.get("unlimited") else "Giới hạn thận trọng"
    ) if scan else str(run.get("mode") or "—")
    meta = [
        ("Đối tượng rà soát", target),
        ("Thời gian thực hiện", format_run_time(run.get("started_at"), run.get("finished_at"))),
        ("Mã báo cáo", report_code(run)),
        ("Phạm vi", "Thông tin công khai · quét thụ động" + (" · có dò đường dẫn chủ động" if cfg.get("probe_common_paths") else "")),
    ]
    hero_meta = "".join(f"<div><span>{_e(k)}</span><strong>{_e(v if v is not None else '—')}</strong></div>" for k, v in meta)

    run_rows = [
        ("Mục tiêu", scan_url or run.get("target") or "(chế độ nội bộ, không có domain)"),
        ("Mã lần chạy", run.get("run_id")),
        ("Chế độ", run.get("mode")),
        ("Bắt đầu / kết thúc (UTC)", f"{run.get('started_at') or '—'} / {run.get('finished_at') or '—'}"),
        ("Số Rule áp dụng", run.get("rules_total")),
        ("SHA-256 dữ liệu đầu vào", run.get("input_sha256")),
        ("Tạo báo cáo lúc", document.get("generated_at")),
    ]
    dl = "".join(f"<dt>{_e(k)}</dt><dd>{_e(v if v is not None else '—')}</dd>" for k, v in run_rows)
    scan_dl = ""
    if scan:
        rows_html = "".join(f"<dt>{_e(k)}</dt><dd>{_e(v if v is not None else '—')}</dd>" for k, v in scan_rows(scan))
        scan_dl = f'<h3 style="margin:14px 0 6px">Cấu hình và kết quả quét</h3><dl>{rows_html}</dl>' + scan_info_block(scan)

    csp = f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; base-uri 'none'; form-action 'none'"
    return (
        "<!doctype html>\n"
        '<html lang="vi"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<meta http-equiv="Content-Security-Policy" content="{_e(csp)}">'
        "<title>Báo cáo phát hiện dữ liệu</title>"
        f'<style>{_CSS}</style></head><body><div class="wrap">'
        '<div class="topline"><div class="brand">Báo cáo OSINT · Rà soát thông tin lộ lọt</div>'
        "<div>Nội bộ · Có chứa dữ liệu nhạy cảm</div></div>"
        '<header class="hero"><div class="eyebrow">Rà soát thông tin công khai của một trang web</div>'
        "<h1>Báo cáo rà soát nguy cơ lộ lọt thông tin</h1>"
        '<p class="subtitle">Kết quả thu thập và phân tích nguồn thông tin công khai nhằm nhận diện dữ liệu có khả năng nhạy cảm, dấu vết hạ tầng và các tài nguyên cần được kiểm tra thêm.</p>'
        f'<div class="hero-meta">{hero_meta}</div></header>'
        '<div class="notice"><div class="symbol">⚠</div><div><b>Lưu ý về diễn giải kết quả.</b> '
        "Các phát hiện trong báo cáo là dấu hiệu được nhận diện tự động từ nguồn dữ liệu thu thập được. Việc phát hiện một chuỗi khớp quy tắc không đồng nghĩa dữ liệu đã bị khai thác, đang còn hiệu lực hoặc chắc chắn là thông tin nhạy cảm. "
        "Chưa có bước xác minh: mọi phát hiện đều là dấu hiệu tự động, chưa được xác minh. "
        "Chỉ khoá, mật khẩu, token (nhóm Credentials &amp; Secrets) được che một phần; mọi loại thông tin khác (họ tên, địa chỉ, email, số điện thoại, số giấy tờ…) hiện nguyên văn. "
        "Báo cáo chứa dữ liệu nhạy cảm, không chia sẻ công khai.</div></div>"
        '<nav class="nav"><a href="#tong-quan">Tổng quan</a><a href="#pham-vi">Phạm vi</a>'
        '<a href="#chi-tiet">Chi tiết</a><a href="#gioi-han">Giới hạn</a><a href="#quy-uoc">Quy ước</a></nav>'
        '<section class="section" id="tong-quan"><div class="section-head"><div><h2>01. Tổng quan</h2>'
        '<div class="section-desc">Các chỉ số chính của lần quét</div></div></div>'
        f'{overview_html(exposure, public, names, stats, cover.get("collection") or {}, scan, cover.get("run_fully_scanned"), cover.get("resources_scanned"), _blocker_count(cover.get("run_blockers"), "collection_not_attempted"))}</section>'
        '<section class="section" id="pham-vi"><div class="section-head"><div><h2>02. Phương pháp và phạm vi</h2>'
        '<div class="section-desc">Chuỗi xử lý và cấu hình lần quét, để truy vết được</div></div></div>'
        f'{method_html(scan, cover, stats, run)}'
        f'<div class="card" style="margin-top:12px"><dl>{dl}</dl>{scan_dl}</div></section>'
        '<section class="section" id="chi-tiet"><div class="section-head"><div><h2>03. Danh sách phát hiện</h2>'
        '<div class="section-desc">Giá trị khoá, mật khẩu, token đã được che một phần; bấm “Chi tiết” ở mỗi dòng để xem ngữ cảnh và nơi tìm thấy</div></div>'
        '<button type="button" class="btn" id="f-print">In / Xuất PDF</button></div>'
        '<div class="filters"><input id="f-q" type="search" placeholder="Tìm theo giá trị, Rule hoặc URL">'
        f'<select id="f-cat"><option value="">Mọi danh mục</option>{options}</select>'
        '<select id="f-sev"><option value="">Mọi mức nghiêm trọng</option><option value="high">Cao</option>'
        '<option value="medium">Trung bình</option><option value="low">Thấp</option></select>'
        '<select id="f-conf"><option value="">Mọi độ chắc chắn</option><option value="high">Cao</option>'
        '<option value="medium">Trung bình</option><option value="low">Thấp</option></select>'
        '<span id="f-n" class="count"></span><button type="button" id="f-clear" class="btn">Xoá bộ lọc</button></div>'
        "<h3>Nghi lộ lọt (xem trước)</h3>"
        f"{exposure_html}{public_html}</section>"
        '<section class="section" id="gioi-han"><div class="section-head"><div><h2>04. Giới hạn và độ bao phủ</h2>'
        '<div class="section-desc">Phần nào chưa quét được và vì sao</div></div></div>'
        f'{limits_html(cover, stats, scan)}</section>'
        '<section class="section" id="quy-uoc"><div class="section-head"><div><h2>05. Quy ước phân loại</h2></div></div>'
        '<div class="card"><p><span class="status s-high">Mức nghiêm trọng</span> Mức tác động tiềm tàng nếu dữ liệu là thật và bị lộ, theo loại dữ liệu '
        "(Cao: khoá, mật khẩu, token, khoá riêng, CCCD, tài khoản ngân hàng, thẻ; Trung bình: cấu hình mạng, hostname, đường dẫn và IP nội bộ, "
        "tệp sao lưu/cấu hình/nhật ký; Thấp: họ tên, ngày sinh, địa chỉ, email, điện thoại, tác giả).</p>"
        '<p><span class="status s-info">Độ chắc chắn của mẫu</span> Mẫu của Rule khớp đáng tin đến đâu; không phải độ thật hay mức nguy hiểm của dữ liệu.</p>'
        '<p><span class="status s-pub">Thông tin công khai</span> Email, điện thoại, tên miền, mã số thuế, họ tên/ngày sinh/quê quán kèm nhãn nằm trong nội dung nhìn thấy của trang web '
        "được tách riêng để tham khảo, không tính vào nghi lộ lọt.</p>"
        '<p class="small muted">Các trục này độc lập nhau: một phát hiện có thể có mức nghiêm trọng cao nhưng độ chắc chắn thấp. '
        "Công cụ không xác minh được giá trị có thật hay còn hiệu lực.</p></div></section>"
        f'<footer class="footer"><div><b>OSINT · báo cáo phát hiện dữ liệu</b><br>Thông tin nhạy cảm, chỉ dùng cho mục đích đánh giá được phê duyệt.</div>'
        f'<div>Mã lần chạy: {_e(run.get("run_id"))} · Tạo lúc {_e(document.get("generated_at"))}</div></footer>'
        f'</div><script nonce="{nonce}">{_JS}</script></body></html>\n'
    )
