"""
Punto de entrada principal para la interfaz de línea de comandos (CLI) de VULNMINER.
Implementa el comando 'vulnminer scan' con Typer y Rich.
"""

import os
import sys
from pathlib import Path
from typing import Optional
import typer
from rich.console import Console

from vulnminer.discovery.service_detector import ServiceDiscovery
from vulnminer.analyzers.python_analyzer import PythonAnalyzer
from vulnminer.analyzers.js_analyzer import JavaScriptAnalyzer
from vulnminer.analyzers.config_analyzer import ConfigurationAnalyzer
from vulnminer.analyzers.base import CodeFindingUnit
from vulnminer.ml.inference import InferenceEngine
from vulnminer.reporting.console_reporter import ConsoleReporter
from vulnminer.reporting.json_reporter import JsonReporter
from vulnminer.reporting.html_reporter import HtmlReporter

app = typer.Typer(
    name="vulnminer",
    help="Herramienta inteligente de minería de datos para la clasificación de vulnerabilidades en microservicios."
)
console = Console()

@app.command(name="version")
def version():
    """Muestra la versión instalada de VULNMINER y sus estándares soportados."""
    console.print("[bold cyan]VULNMINER[/bold cyan] versión [bold green]1.0.0[/bold green]")
    console.print("Estándares soportados: OWASP Top 10:2025, OWASP API Security Top 10:2023")

@app.command(name="scan")
def scan(
    path: str = typer.Argument(".", help="Directorio raíz del proyecto o microservicio a escanear."),
    standards: str = typer.Option("owasp2025,api2023", "--standards", "-s", help="Estándares de seguridad a evaluar separados por comas."),
    format: str = typer.Option("json,html", "--format", "-f", help="Formatos de reporte a exportar (json, html)."),
    output: str = typer.Option("./reports", "--output", "-o", help="Directorio destino para guardar los reportes generados."),
    exclude: Optional[str] = typer.Option(None, "--exclude", "-e", help="Directorios adicionales a excluir separados por comas.")
):
    """
    Ejecuta un análisis estático inteligente sobre la arquitectura de microservicios.
    """
    project_path = Path(path).resolve()
    output_dir = Path(output).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    if not project_path.exists():
        console.print(f"[bold red]Error:[/bold red] La ruta especificada no existe: {project_path}")
        raise typer.Exit(code=1)

    custom_excl = set([d.strip() for d in exclude.split(",") if d.strip()]) if exclude else None

    with console.status("[bold green]Descubriendo microservicios y mapeando arquitectura...[/bold green]", spinner="dots"):
        discovery = ServiceDiscovery(root_path=str(project_path), custom_exclusions=custom_excl)
        services = discovery.discover_services()

    # Recolectar archivos por analizador
    py_analyzer = PythonAnalyzer()
    js_analyzer = JavaScriptAnalyzer()
    cfg_analyzer = ConfigurationAnalyzer()

    all_units: list[CodeFindingUnit] = []
    total_files_scanned = 0

    with console.status("[bold green]Extrayendo unidades sintácticas y características de seguridad...[/bold green]", spinner="dots"):
        for svc in services:
            for fp in svc.files:
                total_files_scanned += 1
                fname = fp.name.lower()
                ext = fp.suffix.lower()

                try:
                    if ext == ".py":
                        units = py_analyzer.analyze(fp, svc.name)
                        all_units.extend(units)
                    elif ext in {".js", ".mjs", ".ts"}:
                        units = js_analyzer.analyze(fp, svc.name)
                        all_units.extend(units)
                    elif ext in {".yml", ".yaml", ".properties"} or fname == "dockerfile":
                        units = cfg_analyzer.analyze(fp, svc.name)
                        all_units.extend(units)
                except Exception as ex:
                    # Registro silencioso ante archivos problemáticos para no detener el escaneo
                    continue

    # Rutas relativas a la raíz del proyecto para los reportes
    for u in all_units:
        try:
            u.display_path = u.file_path.resolve().relative_to(project_path).as_posix()
        except ValueError:
            u.display_path = str(u.file_path)

    # Inferencia del modelo de Machine Learning
    with console.status("[bold green]Ejecutando inferencia supervisada mediante modelo SEMMA...[/bold green]", spinner="dots"):
        try:
            inference = InferenceEngine()
            findings = inference.predict_units(all_units)
        except Exception as ex:
            console.print(f"[bold red]Error durante la inferencia del modelo:[/bold red] {ex}")
            raise typer.Exit(code=1)

    # Presentación en Consola
    reporter = ConsoleReporter()
    reporter.print_scan_results(
        project_name=project_path.name,
        services=services,
        total_files=total_files_scanned,
        findings=findings
    )

    # Generación de Reportes
    requested_formats = [fmt.strip().lower() for fmt in format.split(",")]
    generated_reports = []

    if "json" in requested_formats:
        json_rep = JsonReporter()
        json_file = output_dir / "analisis.json"
        json_rep.generate_report(
            project_name=project_path.name,
            project_root=project_path,
            services=services,
            total_files=total_files_scanned,
            findings=findings,
            output_file=json_file
        )
        generated_reports.append(str(json_file))

    if "html" in requested_formats:
        html_rep = HtmlReporter()
        html_file = output_dir / "analisis.html"
        html_rep.generate_report(
            project_name=project_path.name,
            services=services,
            total_files=total_files_scanned,
            findings=findings,
            output_file=html_file
        )
        generated_reports.append(str(html_file))

    console.rule("[bold cyan]REPORTES GENERADOS[/bold cyan]")
    for r in generated_reports:
        console.print(f"📄 [green]{r}[/green]")
    console.rule(style="cyan")

def main():
    app()

if __name__ == "__main__":
    main()
