"""
Generador de reportes JSON normalizados para VULNMINER.
Cumple con la estructura requerida por el estándar de evaluación del laboratorio.
"""

import os
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any

from vulnminer.analyzers.base import CodeFindingUnit
from vulnminer.discovery.service_detector import MicroserviceInfo
from vulnminer.classification.catalog import OwaspCatalog

class JsonReporter:
    def __init__(self):
        self.catalog = OwaspCatalog()

    def generate_report(
        self,
        project_name: str,
        project_root: Path,
        services: List[MicroserviceInfo],
        total_files: int,
        findings: List[CodeFindingUnit],
        output_file: Path
    ) -> Dict[str, Any]:
        # Resumen de categorías detectadas
        summary_web: Dict[str, int] = {}
        summary_api: Dict[str, int] = {}
        summary_sev: Dict[str, int] = {}

        for f in findings:
            if f.owasp_web and f.owasp_web != "None":
                summary_web[f.owasp_web] = summary_web.get(f.owasp_web, 0) + 1
            if f.owasp_api and f.owasp_api != "None":
                summary_api[f.owasp_api] = summary_api.get(f.owasp_api, 0) + 1
            summary_sev[f.severity] = summary_sev.get(f.severity, 0) + 1

        all_langs = set()
        for s in services:
            all_langs.update(s.detected_languages)

        report_data = {
            "project_name": project_name,
            "project_root": str(project_root),
            "scan_date": datetime.now(timezone.utc).isoformat(),
            "model_version": "1.0.0",
            "microservices_identified": [s.to_dict() for s in services],
            "files_analyzed": total_files,
            "languages_detected": sorted(list(all_langs)),
            "total_findings": len(findings),
            "summary_by_severity": summary_sev,
            "summary_by_category": {
                "owasp_top_10_2025": summary_web,
                "owasp_api_security_top_10_2023": summary_api
            },
            "unevaluated_categories": self.catalog.get_unevaluated_categories(),
            "findings": [f.to_dict() for f in findings]
        }

        output_file.parent.mkdir(parents=True, exist_ok=True)
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False)

        return report_data
