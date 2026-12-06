"""Interfaz de línea de comandos de VULNMINER."""

from importlib.metadata import version as package_version
from pathlib import Path
from time import perf_counter

import typer
from rich.console import Console

from vulnminer.analyzers.base import AnalysisError, SkippedFile
from vulnminer.analyzers.config_analyzer import ConfigurationAnalyzer
from vulnminer.analyzers.js_analyzer import JavaScriptAnalyzer
from vulnminer.analyzers.python_analyzer import PythonAnalyzer
from vulnminer.discovery.service_detector import ServiceDiscovery, file_language
from vulnminer.ml.inference import InferenceEngine
from vulnminer.reporting.console_reporter import ConsoleReporter
from vulnminer.reporting.html_reporter import HtmlReporter
from vulnminer.reporting.json_reporter import JsonReporter, scan_details

app = typer.Typer(name="vulnminer", help="Clasifica posibles hallazgos de seguridad en microservicios.")
console = Console()


def _accepted(value, choices, option):
    items = tuple(dict.fromkeys(item.strip().lower() for item in value.split(",") if item.strip()))
    if not items or not set(items) <= set(choices):
        raise typer.BadParameter(f"Valores admitidos: {', '.join(choices)}", param_hint=option)
    return items


def _check_output_dir(output):
    path = Path(output).absolute()
    for parent in (path, *path.parents):
        if parent.is_symlink() or getattr(parent, "is_junction", lambda: False)():
            raise ValueError("La ruta de salida contiene un enlace")
    return path.resolve()


def _extract(discovery, services):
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


@app.command(name="version")
def version():
    """Muestra la versión instalada y los estándares disponibles."""
    console.print(f"VULNMINER {package_version('vulnminer')}")
    console.print("OWASP Top 10:2025 y OWASP API Security Top 10:2023")


@app.command()
def scan(
    path: str = typer.Argument(".", help="Directorio raíz del proyecto."),
    standards: str = typer.Option("owasp2025,api2023", "--standards", "-s", help="Estándares separados por comas."),
    format: str = typer.Option("json,html", "--format", "-f", help="Formatos separados por comas."),
    output: str = typer.Option("./reports", "--output", "-o", help="Directorio de salida."),
    exclude: str | None = typer.Option(None, "--exclude", "-e", help="Directorios adicionales a excluir."),
):
    """Descubre componentes y analiza archivos de forma estática."""
    start = perf_counter()
    requested_formats = _accepted(format, ("json", "html"), "--format")
    selected = _accepted(standards, ("owasp2025", "api2023"), "--standards")
    project_path = Path(path).resolve()
    if not project_path.is_dir():
        console.print("Error: la ruta del proyecto debe ser un directorio", markup=False)
        raise typer.Exit(code=1)
    try:
        output_dir = _check_output_dir(output)
        exclusions = {name.strip() for name in (exclude or "").split(",") if name.strip()}
        discovery = ServiceDiscovery(project_path, exclusions, excluded_path=output_dir)
        with console.status("Descubriendo microservicios y extrayendo unidades"):
            services = discovery.discover_services()
            units, analyzed = _extract(discovery, services)
        with console.status("Ejecutando inferencia supervisada"):
            engine = InferenceEngine()
            findings = []
            for offset in range(0, len(units), 128):
                findings.extend(engine.predict_units(units[offset:offset + 128], standards=selected))
        details = scan_details(discovery, analyzed, selected, findings, engine, perf_counter() - start)
        ConsoleReporter().print_scan_results(project_path.name, services, len(analyzed), findings)
        console.print(f"Archivos omitidos: {details['files_skipped']} | Errores: {len(details['analysis_errors'])}")
        if details["languages_not_supported"]:
            console.print("Lenguajes sin análisis: " + ", ".join(details["languages_not_supported"]))
        if "json" in requested_formats:
            JsonReporter().generate_report(project_path.name, project_path, services, len(analyzed), findings,
                                           output_dir / "analisis.json", details=details)
        if "html" in requested_formats:
            HtmlReporter().generate_report(project_path.name, services, len(analyzed), findings,
                                           output_dir / "analisis.html", details=details)
    except (OSError, RuntimeError, ValueError, KeyError, ImportError) as exc:
        console.print(f"Error al analizar o generar reportes: {exc}", markup=False)
        raise typer.Exit(code=1) from exc
    for extension in requested_formats:
        console.print(str(output_dir / f"analisis.{extension}"), markup=False)


def main():
    app()


if __name__ == "__main__":
    main()
