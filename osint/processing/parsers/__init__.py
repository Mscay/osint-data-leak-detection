"""Parser interface and registry; concrete format parsers are added separately."""

from .base import (
    Parser,
    ParserError,
    ParserInputError,
    ParserMetadata,
    ParserMetadataError,
    ParserOutputError,
    ResourceNotEligibleError,
)
from .registry import (
    ParserConflictError,
    ParserNotFoundError,
    ParserRegistrationError,
    ParserRegistry,
    ParserSelection,
)
from .pdf import PDFParser
from .html import HTMLParser
from .docx import DOCXParser
from .xlsx import XLSXParser
from .csv import CSVParser
from .json import JSONParser
from .txt import TXTParser
from .decoder import DecodedText, Decoder, DecodingError

__all__ = [
    "DecodedText",
    "Decoder",
    "DecodingError",
    "Parser",
    "ParserConflictError",
    "ParserError",
    "ParserInputError",
    "ParserMetadata",
    "ParserMetadataError",
    "ParserNotFoundError",
    "ParserOutputError",
    "PDFParser",
    "HTMLParser",
    "DOCXParser",
    "XLSXParser",
    "CSVParser",
    "JSONParser",
    "TXTParser",
    "ParserRegistrationError",
    "ParserRegistry",
    "ParserSelection",
    "ResourceNotEligibleError",
]
