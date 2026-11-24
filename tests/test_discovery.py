import pytest
from pathlib import Path
from vulnminer.discovery.service_detector import ServiceDiscovery

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "proyecto-microservicios"

def test_service_discovery():
    discovery = ServiceDiscovery(root_path=str(FIXTURE_DIR))
    services = discovery.discover_services()

    assert len(services) >= 3, f"Se esperaban al menos 3 microservicios, se encontraron {len(services)}"
    service_names = {s.name for s in services}

    assert "api-gateway" in service_names
    assert "user-service" in service_names
    assert "order-service" in service_names or "product-service" in service_names

def test_languages_detected():
    discovery = ServiceDiscovery(root_path=str(FIXTURE_DIR))
    services = discovery.discover_services()

    languages = set()
    for s in services:
        languages.update(s.detected_languages)

    assert "javascript" in languages
    assert "python" in languages
