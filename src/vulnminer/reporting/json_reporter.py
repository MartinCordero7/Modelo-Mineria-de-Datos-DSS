"""Resumen común y exportación JSON de VULNMINER."""

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile

from vulnminer.utils.sanitizer import mask_sensitive_data


def _sanitize_values(value):
    if isinstance(value, str):
        return mask_sensitive_data(value)
    if isinstance(value, list):
        return [_sanitize_values(item) for item in value]
    if isinstance(value, dict):
        return {key: _sanitize_values(item) for key, item in value.items()}
    return value


def write_report(output_file: Path, text: str):
    output_file.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=output_file.parent, delete=False) as stream:
        temporary = Path(stream.name)
    try:
        temporary.write_text(text, encoding="utf-8")
        temporary.replace(output_file)
    finally:
        temporary.unlink(missing_ok=True)


def scan_details(discovery, analyzed, standards, findings, engine, seconds):
    return {
        "model_version": engine.metadata["version"],
        "dataset_sha256": engine.metadata["dataset_sha256"],
        "standards": list(standards),
        "analyzed_paths": analyzed,
        "files_skipped": sum(item["kind"] == "archivo" for item in discovery.omitted),
        "omitted_items": discovery.omitted,
        "languages_not_supported": sorted(discovery.unsupported_languages),
        "analysis_errors": discovery.errors,
        "duration_seconds": round(seconds, 4),
        "findings_categorized": sum(bool(unit.category_scores) for unit in findings),
        "findings_pending_review": sum(unit.verification_status == "Pendiente de revisión" for unit in findings),
        "summary_by_status": dict(Counter(unit.verification_status for unit in findings)),
        "unevaluated_categories": engine.catalog.get_unevaluated_categories(engine.metadata, standards),
    }


class JsonReporter:
    def generate_ci_report(self, report_data, output_file):
        sanitized = _sanitize_values(report_data)
        write_report(output_file, json.dumps(sanitized, indent=2, ensure_ascii=False, allow_nan=False) + "\n")

    def generate_report(self, project_name, project_root, services, total_files, findings, output_file, *, details=None):
        report_data = {
            "project_name": project_name,
            "project_root": str(project_root),
            "scan_date": datetime.now(timezone.utc).isoformat(),
            "microservices_identified": [service.to_dict() for service in services],
            "microservice_count": sum(service.role == "servicio" for service in services),
            "files_analyzed": total_files,
            "languages_detected": sorted({lang for service in services for lang in service.detected_languages}),
            "total_findings": len(findings),
            "summary_by_severity": dict(Counter(unit.severity for unit in findings)),
            "summary_by_service": dict(Counter(unit.service_name for unit in findings)),
            "summary_by_category": {
                "owasp_top_10_2025": dict(Counter(label for unit in findings for label in unit.owasp_web_categories)),
                "owasp_api_security_top_10_2023": dict(Counter(label for unit in findings for label in unit.owasp_api_categories)),
            },
            "findings": [unit.to_dict() for unit in findings],
            **(details or {}),
        }
        write_report(output_file, json.dumps(report_data, indent=2, ensure_ascii=False) + "\n")
        return report_data
