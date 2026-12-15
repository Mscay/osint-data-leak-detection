import ast
from importlib.util import resolve_name
from pathlib import Path

import pytest

from osint.detection import categories as c, rule_models


EXPECTED = (
    ("email_address", "Email Address", "P1", ()),
    ("phone_number", "Phone Number", "P1", ()),
    ("national_id", "National ID", "P1", ()),
    ("ip_address", "IP Address", "P1", ("host",)),
    ("domain_subdomain", "Domain & Subdomain", "P2", ("host",)),
    ("internal_path", "Internal Path", "P2", ("path",)),
    ("hostname", "Hostname", "P2", ("host",)),
    ("personal_information", "Personal Information", "P1", ()),
    ("credentials_secrets", "Credentials & Secrets", "P1", ("userinfo", "query", "path")),
    ("network_infrastructure", "Network & Infrastructure Information", "P2", ()),
    ("configuration_file", "Configuration Files", "P1", ("path", "basename")),
    ("backup_file", "Backup Files", "P1", ("path", "basename")),
    ("archive_file", "Archive Files", "P2", ("path", "basename")),
    ("database_dump", "Database Dumps", "P1", ("path", "basename")),
    ("log_file", "Log Files", "P1", ("path", "basename")),
    ("git_metadata", "Git Metadata", "P1", ("path", "basename")),
    ("private_key_file", "Private Key Files", "P1", ("path", "basename")),
)


def test_category_registry_order_groups_and_ids():
    categories = c.all_categories()
    assert len(categories) == 17
    assert c.CATEGORY_IDS == tuple(row[0] for row in EXPECTED)
    assert len(set(c.CATEGORY_IDS)) == 17
    assert tuple(item.category_id for item in categories) == c.CATEGORY_IDS
    assert len(c.categories_in_group(c.GROUP_SENSITIVE_INFORMATION)) == 10
    assert len(c.categories_in_group(c.GROUP_SENSITIVE_FILES)) == 7
    assert c.categories_in_group("unknown") == ()
    assert c.TAXONOMY_VERSION == "1.0"


@pytest.mark.parametrize("index,expected", tuple(enumerate(EXPECTED)))
def test_category_p19_names_priorities_and_scope(index, expected):
    category_id, name, priority, components = expected
    category = c.get_category(category_id)
    group_b = index >= 10
    assert category.name == name
    assert category.group == ("sensitive_files" if group_b else "sensitive_information")
    assert category.priority == priority
    assert category.description
    assert category.allows_content is not group_b
    assert category.allows_metadata is True
    assert category.url_components == frozenset(components)
    assert category.allows_local_file_name is group_b


@pytest.mark.parametrize("value", [None, 123, "", "EMAIL_ADDRESS", " email_address"])
def test_unknown_category(value):
    assert c.is_valid_category_id(value) is False
    with pytest.raises(ValueError, match="category_id"):
        c.get_category(value)


def _processing_imports(source):
    imports = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                module = resolve_name("." * node.level + module, "osint.detection")
            imports.append(module)
            imports.extend(f"{module}.{alias.name}" for alias in node.names)
    return [name for name in imports if name == "osint.processing" or name.startswith("osint.processing.")]


@pytest.mark.parametrize("module", [c, rule_models], ids=["categories", "rule-models"])
def test_detection_models_do_not_import_processing(module):
    source = Path(module.__file__).read_text(encoding="utf-8")
    assert not _processing_imports(source)


@pytest.mark.parametrize("source", [
    "import osint.processing.models",
    "from osint.processing import models",
    "from ..processing import models",
    "from .. import processing",
], ids=["absolute-import", "absolute-from", "relative-from", "relative-alias"])
def test_processing_import_check_detects_absolute_and_relative(source):
    assert _processing_imports(source)
