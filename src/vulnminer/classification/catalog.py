"""
Catálogo centralizado de las 20 categorías de OWASP Top 10:2025 y OWASP API Security 2023.
"""

import os
import json
from typing import Dict, Any, List

CATALOG_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "..", "mappings", "owasp_catalog.json")

class OwaspCatalog:
    def __init__(self, catalog_file: str = None):
        self.catalog_file = catalog_file or os.path.abspath(CATALOG_PATH)
        self.data: Dict[str, Any] = self._load()

    def _load(self) -> Dict[str, Any]:
        if os.path.exists(self.catalog_file):
            with open(self.catalog_file, "r", encoding="utf-8") as f:
                return json.load(f)
        return {"standards": {"owasp_top_10_2025": [], "owasp_api_security_top_10_2023": []}}

    def get_category_info(self, code: str) -> Dict[str, Any]:
        """Busca información oficial de una categoría en ambos estándares."""
        for std, cats in self.data.get("standards", {}).items():
            for c in cats:
                if c["id"] == code:
                    return c
        return {
            "id": code,
            "name": "Categoría no documentada",
            "description": "Sin descripción oficial en catálogo",
            "evaluation_status": "pendiente_revision"
        }

    def get_all_categories(self) -> List[Dict[str, Any]]:
        cats = []
        for std, cat_list in self.data.get("standards", {}).items():
            cats.extend(cat_list)
        return cats

    def get_unevaluated_categories(self) -> List[Dict[str, Any]]:
        return [c for c in self.get_all_categories() if c.get("evaluation_status") == "no_evaluada"]
