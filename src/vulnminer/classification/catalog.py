"""Catálogo completo de ambos estándares y cobertura del artefacto activo."""

import json
from pathlib import Path

CATALOG_PATH = Path(__file__).resolve().parents[1] / "resources/owasp_catalog.json"


class OwaspCatalog:
    def __init__(self, catalog_file=CATALOG_PATH):
        self.data = json.loads(Path(catalog_file).read_text(encoding="utf-8"))
        self.categories = {entry["id"]: entry for entries in self.data["standards"].values() for entry in entries}
        if len(self.categories) != 20:
            raise ValueError("El catálogo OWASP debe contener las veinte categorías")

    def get_category_info(self, code):
        return self.categories.get(code, {"id": code, "name": "Categoría indeterminada"})

    def get_all_categories(self):
        return list(self.categories.values())

    def get_unevaluated_categories(self, metadata=None, standards=("owasp2025", "api2023")):
        metrics = (metadata or {}).get("category_metrics", {})
        result = []
        for label, entry in self.categories.items():
            standard = "api2023" if label.startswith("API") else "owasp2025"
            if standard not in standards:
                continue
            evidence = metrics.get(label, {})
            if evidence.get("trained") and evidence.get("support"):
                continue
            reason = ("La categoría carece de positivos en la prueba reservada." if evidence.get("trained")
                      else "No se publicó un clasificador validado para esta categoría.")
            result.append({**entry, "evaluation_status": "no_evaluada", "reason": reason})
        return result
