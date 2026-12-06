"""
Generador de reportes en consola para VULNMINER utilizando Rich.
Produce una presentación ejecutiva y estructurada de los microservicios y hallazgos.
"""

from typing import List, Dict, Any
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

from vulnminer.analyzers.base import CodeFindingUnit
from vulnminer.discovery.service_detector import MicroserviceInfo
from vulnminer.utils.sanitizer import mask_sensitive_data

class ConsoleReporter:
    def __init__(self):
        self.console = Console()

    def print_scan_results(
        self,
        project_name: str,
        services: List[MicroserviceInfo],
        total_files: int,
        findings: List[CodeFindingUnit]
    ):
        self.console.print("\n")
        self.console.rule("[bold cyan]VULNMINER - SECURITY SCAN[/bold cyan]", style="cyan")
        self.console.print("Proyecto:", Text(project_name))
        self.console.print(f"[bold]Microservicios identificados:[/bold] {sum(s.role == 'servicio' for s in services)}")
        self.console.print(f"[bold]Archivos analizados:[/bold] {total_files}")
        self.console.print(f"[bold]Hallazgos potenciales:[/bold] [bold red]{len(findings)}[/bold red]")
        self.console.rule(style="cyan")

        # Tabla de Microservicios descubiertos
        svc_table = Table(title="Microservicios Detectados", header_style="bold magenta", border_style="dim")
        svc_table.add_column("Servicio", style="bold green")
        svc_table.add_column("Framework / Tipo", style="cyan")
        svc_table.add_column("Lenguajes", style="yellow")
        svc_table.add_column("Archivos", justify="right")

        for s in services:
            svc_table.add_row(
                Text(s.name),
                s.framework,
                ", ".join(sorted(s.detected_languages)),
                str(len(s.files))
            )
        self.console.print(svc_table)
        self.console.print("\n")

        # Desglose de Hallazgos Individuales
        if not findings:
            self.console.print(Panel("La puntuación del modelo quedó por debajo del umbral en los fragmentos analizados."))
            return

        for idx, f in enumerate(findings, 1):
            sev_color = {
                "Crítica": "bold red",
                "Alta": "bold orange3",
                "Media": "bold yellow",
                "Baja": "bold blue",
                "Informativa": "bold white"
            }.get(f.severity, "white")

            finding_text = Text()
            finding_text.append(f"Servicio: ", style="bold")
            finding_text.append(f"{f.service_name}\n")
            finding_text.append(f"Archivo:  ", style="bold")
            finding_text.append(f"{f.display_path or f.file_path}\n")
            finding_text.append(f"Línea:    ", style="bold")
            finding_text.append(f"{f.line_start}\n\n")

            if f.owasp_web and f.owasp_web != "None":
                finding_text.append(f"OWASP Top 10: ", style="bold cyan")
                finding_text.append(f"{f.owasp_web}\n")
            if f.owasp_api and f.owasp_api != "None":
                finding_text.append(f"OWASP API:    ", style="bold magenta")
                finding_text.append(f"{f.owasp_api}\n")
            finding_text.append(f"Debilidad:    ", style="bold yellow")
            finding_text.append(f"{f.cwe_id}\n\n")

            finding_text.append(f"Problema potencial:\n", style="bold red")
            finding_text.append(f"{f.problem_description}\n\n")

            finding_text.append(f"Evidencia:    ", style="bold")
            finding_text.append(f"{mask_sensitive_data(f.evidence)}\n")
            finding_text.append(f"Confianza:    ", style="bold")
            finding_text.append(f"{f.confidence:.2f}\n")
            finding_text.append(f"Severidad:    ", style="bold")
            finding_text.append(f"{f.severity} ", style=sev_color)
            finding_text.append(f"({f.severity_justification})\n")
            finding_text.append(f"Estado:       ", style="bold")
            finding_text.append(f"{f.verification_status}\n\n")
            finding_text.append(f"Recomendación:", style="bold green")
            finding_text.append(f"\n{f.recommendation}\n")

            panel = Panel(
                finding_text,
                title=f"[bold]HALLAZGO {idx:03d}[/bold]",
                border_style=sev_color.split()[-1],
                subtitle=Text(f.file_path.name, style="dim")
            )
            self.console.print(panel)

        self.console.print("\n")
