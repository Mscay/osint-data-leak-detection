"""Approved P19 category registry and P20 scope constraints."""

from dataclasses import dataclass

TAXONOMY_VERSION = "1.0"
GROUP_SENSITIVE_INFORMATION = "sensitive_information"
GROUP_SENSITIVE_FILES = "sensitive_files"

TARGET_CONTENT = "content"
TARGET_METADATA = "metadata"
TARGET_SOURCE_URL = "source_url"
TARGET_FINAL_URL = "final_url"
TARGET_LOCAL_FILE_NAME = "local_file_name"
SCOPE_TARGETS = (
    TARGET_CONTENT, TARGET_METADATA, TARGET_SOURCE_URL, TARGET_FINAL_URL,
    TARGET_LOCAL_FILE_NAME,
)

COMPONENT_HOST = "host"
COMPONENT_PATH = "path"
COMPONENT_BASENAME = "basename"
COMPONENT_QUERY = "query"
COMPONENT_USERINFO = "userinfo"
URL_COMPONENTS = (
    COMPONENT_HOST, COMPONENT_PATH, COMPONENT_BASENAME, COMPONENT_QUERY,
    COMPONENT_USERINFO,
)


@dataclass(frozen=True)
class Category:
    category_id: str
    name: str
    group: str
    description: str
    priority: str
    allows_content: bool
    allows_metadata: bool
    url_components: frozenset[str]
    allows_local_file_name: bool


_A = GROUP_SENSITIVE_INFORMATION
_B = GROUP_SENSITIVE_FILES
_NONE: frozenset[str] = frozenset()
_HOST = frozenset({COMPONENT_HOST})
_PATH = frozenset({COMPONENT_PATH})
_FILE = frozenset({COMPONENT_PATH, COMPONENT_BASENAME})
_SECRET = frozenset({COMPONENT_USERINFO, COMPONENT_QUERY, COMPONENT_PATH})

_CATEGORIES = (
    Category("email_address", "Email Address", _A, "Địa chỉ thư điện tử cá nhân hoặc tổ chức.", "P1", True, True, _NONE, False),
    Category("phone_number", "Phone Number", _A, "Số điện thoại cá nhân hoặc tổ chức.", "P1", True, True, _NONE, False),
    Category("national_id", "National ID", _A, "CCCD, CMND hoặc giấy tờ định danh tương đương theo phạm vi được phê duyệt.", "P1", True, True, _NONE, False),
    Category("ip_address", "IP Address", _A, "Địa chỉ IPv4 hoặc IPv6.", "P1", True, True, _HOST, False),
    Category("domain_subdomain", "Domain & Subdomain", _A, "Tên miền và tên miền con liên quan đến tổ chức hoặc hệ thống.", "P2", True, True, _HOST, False),
    Category("internal_path", "Internal Path", _A, "Filesystem path của hệ thống mục tiêu và URL path của resource hoặc trong link thuộc ContentUnit.", "P2", True, True, _PATH, False),
    Category("hostname", "Hostname", _A, "Tên máy chủ, máy trạm hoặc thiết bị hạ tầng.", "P2", True, True, _HOST, False),
    Category("personal_information", "Personal Information", _A, "Họ tên, ngày sinh, địa chỉ và thông tin cá nhân khác.", "P1", True, True, _NONE, False),
    Category("credentials_secrets", "Credentials & Secrets", _A, "Mật khẩu, API key, token, connection string, key material và thông tin xác thực.", "P1", True, True, _SECRET, False),
    Category("network_infrastructure", "Network & Infrastructure Information", _A, "Cấu hình mạng, subnet, port, dịch vụ, thiết bị và kiến trúc hạ tầng.", "P2", True, True, _NONE, False),
    Category("configuration_file", "Configuration Files", _B, "File cấu hình ứng dụng hoặc hệ thống.", "P1", False, True, _FILE, True),
    Category("backup_file", "Backup Files", _B, "File có dấu hiệu là bản sao lưu hoặc phiên bản cũ.", "P1", False, True, _FILE, True),
    Category("archive_file", "Archive Files", _B, "Tài nguyên dạng lưu trữ/nén có thể chứa nhiều file.", "P2", False, True, _FILE, True),
    Category("database_dump", "Database Dumps", _B, "File có dấu hiệu là bản xuất cơ sở dữ liệu.", "P1", False, True, _FILE, True),
    Category("log_file", "Log Files", _B, "Nhật ký hoặc bản ghi hoạt động có thể chứa thông tin nhạy cảm.", "P1", False, True, _FILE, True),
    Category("git_metadata", "Git Metadata", _B, "Tài nguyên hoặc thư mục metadata Git.", "P1", False, True, _FILE, True),
    Category("private_key_file", "Private Key Files", _B, "File có dấu hiệu chứa khóa riêng hoặc khóa mật mã.", "P1", False, True, _FILE, True),
)

CATEGORY_IDS = tuple(category.category_id for category in _CATEGORIES)
_BY_ID = {category.category_id: category for category in _CATEGORIES}


def is_valid_category_id(value: object) -> bool:
    return isinstance(value, str) and value in _BY_ID


def get_category(category_id: str) -> Category:
    if not is_valid_category_id(category_id):
        raise ValueError(f"Unknown category_id: {category_id!r}")
    return _BY_ID[category_id]


def all_categories() -> tuple[Category, ...]:
    return _CATEGORIES


def categories_in_group(group: str) -> tuple[Category, ...]:
    return tuple(category for category in _CATEGORIES if category.group == group)
