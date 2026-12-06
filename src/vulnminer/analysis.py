"""Extracción estática e inferencia compartidas entre los comandos."""

from pathlib import Path

from vulnminer.analyzers.base import AnalysisError, SkippedFile
from vulnminer.discovery.service_detector import file_language

STANDARDS = ("owasp2025", "api2023")


def check_output_dir(output):
    path = Path(output).absolute()
    for parent in (path, *path.parents):
        if parent.is_symlink() or getattr(parent, "is_junction", lambda: False)():
            raise ValueError("La ruta de salida contiene un enlace")
    return path.resolve()


def extract(discovery, services):
    from vulnminer.analyzers.config_analyzer import ConfigurationAnalyzer
    from vulnminer.analyzers.js_analyzer import JavaScriptAnalyzer
    from vulnminer.analyzers.python_analyzer import PythonAnalyzer

    python, javascript, configuration = PythonAnalyzer(), JavaScriptAnalyzer(), ConfigurationAnalyzer()
    analyzers = {"python": python, "javascript": javascript, "typescript": javascript}
    units = []
    analyzed = []
    for service in services:
        scanned = []
        for file in service.files:
            path = file.relative_to(discovery.root_path).as_posix()
            analyzer = analyzers.get(file_language(file), configuration)
            try:
                if file.is_symlink() or not file.resolve().is_relative_to(discovery.root_path):
                    raise SkippedFile("Enlace o ruta externa")
                for unit in analyzer.analyze(file, service.name):
                    unit.display_path = path
                    units.append(unit)
            except SkippedFile as exc:
                discovery.omitted.append({"file": path, "kind": "archivo", "reason": str(exc)})
            except (AnalysisError, OSError, RecursionError) as exc:
                reason = str(exc) if isinstance(exc, AnalysisError) else "Archivo ilegible o demasiado anidado"
                discovery.errors.append({"file": path, "kind": "archivo", "reason": reason})
                discovery.omitted.append({"file": path, "kind": "archivo", "reason": "Error de análisis"})
            else:
                analyzed.append(path)
                scanned.append(file)
        service.files[:] = scanned
    return units, analyzed


def predict(engine, units, standards=STANDARDS):
    findings = []
    for offset in range(0, len(units), 128):
        findings.extend(engine.predict_units(units[offset:offset + 128], standards=standards))
    return findings
