"""
Mapeador de correspondencias formales entre debilidades CWE y categorías OWASP.
"""

import os
import json
from typing import Dict, Any, Tuple, Optional

MAPPINGS_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "..", "mappings")

class CweMapper:
    def __init__(self):
        self.web_map = self._load_json(os.path.join(MAPPINGS_DIR, "cwe_to_owasp2025.json"))
        self.api_map = self._load_json(os.path.join(MAPPINGS_DIR, "cwe_to_owasp_api2023.json"))

    def _load_json(self, path: str) -> Dict[str, Any]:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f).get("mappings", {})
        return {}

    def map_cwe_to_standards(self, cwe_id: str) -> Tuple[Optional[str], Optional[str]]:
        """
        Retorna (owasp_web, owasp_api) para una debilidad CWE documentada.
        """
        web_cat = self.web_map.get(cwe_id, {}).get("owasp_id")
        api_cat = self.api_map.get(cwe_id, {}).get("owasp_api_id")
        return web_cat, api_cat

    def infer_cwe_from_owasp(self, owasp_code: str) -> str:
        """
        Retorna la debilidad CWE primaria más representativa para una categoría OWASP.
        """
        inverses = {
            "A01:2025": "CWE-862",
            "A02:2025": "CWE-16",
            "A04:2025": "CWE-327",
            "A05:2025": "CWE-89",
            "A07:2025": "CWE-287",
            "A08:2025": "CWE-502",
            "A10:2025": "CWE-209",
            "API1:2023": "CWE-639",
            "API2:2023": "CWE-287",
            "API3:2023": "CWE-915",
            "API5:2023": "CWE-862",
            "API7:2023": "CWE-918",
            "API8:2023": "CWE-16"
        }
        return inverses.get(owasp_code, "CWE-699")
