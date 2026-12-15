from osint.collection import CollectionConfig, DataCollector
from osint.processing.models import CollectionInput
from osint.processing.parsers import (
    CSVParser,
    JSONParser,
    ParserRegistry,
    TXTParser,
)


def _resource(
    resource_type: str | None,
    content_type: str,
    file_name: str,
) -> CollectionInput:
    return CollectionInput(
        source_url=f"https://example.test/{file_name}",
        final_url=f"https://example.test/{file_name}",
        discovered_from=None,
        discovery_method="seed",
        discovery_input="seed",
        collected_at="2026-11-04T00:00:00+00:00",
        file_name=file_name,
        storage_path=f"output/collected/documents/{file_name}",
        content_type=content_type,
        resource_type=resource_type,
        file_size=10,
        http_status=200,
        content_length=10,
        collection_status="success",
        validation_errors=[],
        storage_path_status="accessible",
        eligible_for_processing=True,
        ineligibility_reasons=[],
        raw_record={},
    )


def _registry() -> ParserRegistry:
    registry = ParserRegistry()
    registry.register(CSVParser())
    registry.register(JSONParser())
    registry.register(TXTParser())
    return registry


def test_text_parsers_register_and_select_by_resource_type_and_mime():
    registry = _registry()
    cases = (
        (_resource("csv", "text/csv", "data.csv"), "csv"),
        (_resource("json", "application/json", "data.json"), "json"),
        (_resource("txt", "text/plain", "notes.txt"), "txt"),
    )

    for resource, expected_name in cases:
        selection = registry.select(resource)
        assert selection.selected is True
        assert selection.parser.name == expected_name


def test_csv_collection_extension_mapping_and_shared_text_plain_mime():
    config = CollectionConfig()
    resource_type = DataCollector._resource_type(
        "text/plain",
        "https://example.test/data.csv",
        config.allowed_content_types,
    )
    assert resource_type == "csv"

    selection = _registry().select(
        _resource("csv", "text/plain", "data.csv")
    )

    assert selection.selected is True
    assert selection.parser.name == "csv"
    assert "resource_type and confirmed by MIME" in selection.reason


def test_shared_text_plain_mime_without_resource_type_is_ambiguous():
    selection = _registry().select(
        _resource(None, "text/plain", "unknown")
    )

    assert selection.selected is False
    assert selection.parser is None
    assert selection.status == "unsupported"
    assert "multiple parsers" in selection.reason


def test_csv_legacy_excel_mime_is_supported():
    selection = _registry().select(
        _resource(
            "csv",
            "application/vnd.ms-excel",
            "legacy.csv",
        )
    )

    assert selection.selected is True
    assert selection.parser.name == "csv"
