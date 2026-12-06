"""Interfaz de línea de comandos de VULNMINER."""

from importlib.metadata import version as package_version
from pathlib import Path
from time import perf_counter

import typer
from rich.console import Console

from vulnminer.analysis import STANDARDS, check_output_dir, predict
from vulnminer.analysis import extract as _extract
from vulnminer.ci.runner import run_ci
from vulnminer.discovery.service_detector import ServiceDiscovery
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
    selected = _accepted(standards, STANDARDS, "--standards")
    project_path = Path(path).resolve()
    if not project_path.is_dir():
        console.print("Error: la ruta del proyecto debe ser un directorio", markup=False)
        raise typer.Exit(code=1)
    try:
        output_dir = check_output_dir(output)
        exclusions = {name.strip() for name in (exclude or "").split(",") if name.strip()}
        discovery = ServiceDiscovery(project_path, exclusions, excluded_path=output_dir)
        with console.status("Descubriendo microservicios y extrayendo unidades"):
            services = discovery.discover_services()
            units, analyzed = _extract(discovery, services)
        with console.status("Ejecutando inferencia supervisada"):
            from vulnminer.ml.inference import InferenceEngine

            engine = InferenceEngine()
            findings = predict(engine, units, selected)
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


@app.command()
def ci(
    path: Path = typer.Argument(".", help="Raíz del repositorio Git."),
    base_sha: str | None = typer.Option(None, help="Hash completo del commit base."),
    head_sha: str | None = typer.Option(None, help="Hash completo del commit analizado."),
    policy: Path | None = typer.Option(None, help="Archivo YAML de política confiable."),
    output: Path = typer.Option("./reports", "--output", "-o", help="Directorio para el reporte JSON."),
    mode: str = typer.Option("incremental", help="Alcance: incremental o full."),
    repo: str | None = typer.Option(None, help="Nombre del repositorio."),
    pr_number: int | None = typer.Option(None, min=1, help="Número de la solicitud de integración."),
    source_branch: str | None = typer.Option(None, help="Rama de origen."),
    target_branch: str | None = typer.Option(None, help="Rama de destino."),
    actor: str | None = typer.Option(None, help="Usuario responsable."),
    run_id: str | None = typer.Option(None, help="Identificador de la ejecución."),
):
    """Evalúa el árbol Git de un commit y escribe analisis-ci.json."""
    code = run_ci(path, base_sha, head_sha, policy, output, mode, {
        "repository": repo, "pr_number": pr_number, "source_branch": source_branch,
        "target_branch": target_branch, "actor": actor, "run_id": run_id,
    })
    raise typer.Exit(code=code)


def main():
    app()


if __name__ == "__main__":
    main()
