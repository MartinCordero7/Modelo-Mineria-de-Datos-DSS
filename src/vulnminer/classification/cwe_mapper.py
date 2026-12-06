"""Correspondencias CWE–OWASP y contexto adicional para las categorías API."""

import json
from pathlib import Path

RESOURCE_DIR = Path(__file__).resolve().parents[1] / "resources"


class CweMapper:
    def __init__(self):
        self.web_map = self._read("cwe_to_owasp2025.json")
        self.api_map = self._read("cwe_to_owasp_api2023.json")

    @staticmethod
    def _read(name):
        return json.loads((RESOURCE_DIR / name).read_text(encoding="utf-8"))["mappings"]

    def categories_for(self, cwe_id, *, api_context=False):
        web = tuple(self.web_map.get(cwe_id, ()))
        api = tuple(self.api_map.get(cwe_id, ())) if api_context else ()
        return web, api

    def map_cwe_to_standards(self, cwe_id, *, api_context=False):
        web, api = self.categories_for(cwe_id, api_context=api_context)
        return next(iter(web), None), next(iter(api), None)
