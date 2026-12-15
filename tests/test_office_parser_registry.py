from osint.processing.models import CollectionInput
from osint.processing.parsers import DOCXParser, ParserRegistry, XLSXParser


def _resource(resource_type: str, content_type: str) -> CollectionInput:
    return CollectionInput(
        source_url="https://example.test/file",
        final_url="https://example.test/file",
        discovered_from=None,
        discovery_method="seed",
        discovery_input="discovery.json",
        collected_at="2026-11-04T00:00:00+00:00",
        file_name="file",
        storage_path="output/collected/documents/file",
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


def test_office_parsers_register_and_select_by_resource_type_and_mime():
    registry = ParserRegistry()
    docx_parser = DOCXParser()
    xlsx_parser = XLSXParser()
    registry.register(docx_parser)
    registry.register(xlsx_parser)

    docx_selection = registry.select(_resource(
        "docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ))
    xlsx_selection = registry.select(_resource(
        "xlsx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ))

    assert docx_selection.selected is True
    assert docx_selection.parser is docx_parser
    assert xlsx_selection.selected is True
    assert xlsx_selection.parser is xlsx_parser


def test_office_registry_reports_inconsistent_format_metadata():
    registry = ParserRegistry()
    registry.register(DOCXParser())
    registry.register(XLSXParser())

    selection = registry.select(_resource(
        "docx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ))

    assert selection.selected is False
    assert selection.status == "inconsistent"
