"""OSINT discovery and data collection for scoped web resources."""

from .collection import CollectionConfig, DataCollector
from .discovery import DiscoveryConfig, WebDiscovery

__all__ = ["CollectionConfig", "DataCollector", "DiscoveryConfig", "WebDiscovery"]
