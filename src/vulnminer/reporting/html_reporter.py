"""
Generador de reportes HTML autónomos, profesionales e interactivos para VULNMINER.
Diseñado sin dependencias externas para visualización local sin conexión.
"""

from pathlib import Path
from datetime import datetime, timezone
from typing import List, Dict, Any

from vulnminer.analyzers.base import CodeFindingUnit
from vulnminer.discovery.service_detector import MicroserviceInfo
from vulnminer.classification.catalog import OwaspCatalog

class HtmlReporter:
    def __init__(self):
        self.catalog = OwaspCatalog()

    def generate_report(
        self,
        project_name: str,
        services: List[MicroserviceInfo],
        total_files: int,
        findings: List[CodeFindingUnit],
        output_file: Path
    ):
        # Conteo de severidades
        sev_counts = {"Crítica": 0, "Alta": 0, "Media": 0, "Baja": 0, "Informativa": 0}
        for f in findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

        scan_date_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Generar bloques HTML para cada hallazgo
        findings_html = []
        for idx, f in enumerate(findings, 1):
            badge_class = {
                "Crítica": "badge-crit",
                "Alta": "badge-high",
                "Media": "badge-med",
                "Baja": "badge-low",
                "Informativa": "badge-info"
            }.get(f.severity, "badge-info")

            snippet_escaped = (
                f.snippet.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
            )

            card = f"""
            <div class="finding-card {badge_class}-border">
                <div class="finding-header">
                    <div>
                        <span class="finding-id">HALLAZGO #{idx:03d}</span>
                        <span class="finding-service">📦 {f.service_name}</span>
                        <span class="finding-file">📄 {f.display_path or Path(f.file_path).name}:{f.line_start}</span>
                    </div>
                    <span class="badge {badge_class}">{f.severity}</span>
                </div>
                <div class="finding-body">
                    <div class="meta-grid">
                        <div><strong>OWASP Web:</strong> <span class="tag tag-web">{f.owasp_web or 'None'}</span></div>
                        <div><strong>OWASP API:</strong> <span class="tag tag-api">{f.owasp_api or 'None'}</span></div>
                        <div><strong>CWE:</strong> <span class="tag tag-cwe">{f.cwe_id}</span></div>
                        <div><strong>Confianza ML:</strong> <span class="confidence">{(f.confidence * 100):.1f}%</span></div>
                    </div>
                    <p><strong>Evidencia Técnica:</strong> {f.evidence}</p>
                    <p><strong>Estado:</strong> <em>{f.verification_status}</em> | <strong>Justificación de Severidad:</strong> {f.severity_justification}</p>
                    
                    <div class="code-box">
                        <div class="code-title">Fragmento Analizado (Línea {f.line_start} a {f.line_end})</div>
                        <pre><code>{snippet_escaped}</code></pre>
                    </div>

                    <div class="recommendation-box">
                        <strong>🛡️ Recomendación de Remediación:</strong>
                        <p>{f.recommendation}</p>
                    </div>
                </div>
            </div>
            """
            findings_html.append(card)

        # Servicios tabla
        services_rows = []
        for s in services:
            services_rows.append(f"""
            <tr>
                <td><strong>{s.name}</strong></td>
                <td>{s.framework}</td>
                <td>{', '.join(s.detected_languages)}</td>
                <td>{len(s.files)}</td>
            </tr>
            """)

        # Categorías no evaluadas
        unevaluated = self.catalog.get_unevaluated_categories()
        unevaluated_rows = []
        for u in unevaluated:
            unevaluated_rows.append(f"""
            <li>
                <strong>{u['id']} - {u['name']}</strong>: 
                <span class="text-muted">{u.get('reason', 'Requiere telemetría o auditoría externa.')}</span>
            </li>
            """)

        html_template = f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VULNMINER - Reporte de Seguridad: {project_name}</title>
    <style>
        :root {{
            --bg-main: #f8fafc;
            --card-bg: #ffffff;
            --text-main: #1e293b;
            --text-muted: #64748b;
            --border-color: #e2e8f0;
            --crit: #ef4444;
            --high: #f97316;
            --med: #f59e0b;
            --low: #3b82f6;
            --info: #64748b;
            --green: #10b981;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background-color: var(--bg-main);
            color: var(--text-main);
            margin: 0;
            padding: 30px;
            line-height: 1.5;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}
        .header {{
            background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
            color: white;
            padding: 25px 35px;
            border-radius: 12px;
            margin-bottom: 25px;
            box-shadow: 0 4px 6px -1px rgba(0,0,0,0.1);
        }}
        .header h1 {{ margin: 0 0 5px 0; font-size: 28px; letter-spacing: -0.5px; }}
        .header p {{ margin: 0; color: #94a3b8; font-size: 14px; }}
        
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-bottom: 25px;
        }}
        .stat-card {{
            background: var(--card-bg);
            padding: 20px;
            border-radius: 10px;
            border: 1px solid var(--border-color);
            box-shadow: 0 1px 3px rgba(0,0,0,0.05);
            text-align: center;
        }}
        .stat-card .value {{ font-size: 32px; font-weight: 700; margin-top: 5px; }}
        .stat-card .label {{ font-size: 13px; color: var(--text-muted); text-transform: uppercase; font-weight: 600; }}

        .severity-breakdown {{
            display: flex;
            gap: 10px;
            margin-bottom: 30px;
        }}
        .sev-pill {{
            flex: 1;
            padding: 12px;
            border-radius: 8px;
            color: white;
            text-align: center;
            font-weight: 600;
        }}
        .pill-crit {{ background-color: var(--crit); }}
        .pill-high {{ background-color: var(--high); }}
        .pill-med {{ background-color: var(--med); }}
        .pill-low {{ background-color: var(--low); }}
        .pill-info {{ background-color: var(--info); }}

        .section-title {{
            font-size: 20px;
            font-weight: 700;
            margin: 30px 0 15px 0;
            border-bottom: 2px solid var(--border-color);
            padding-bottom: 8px;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
            background: white;
            border-radius: 8px;
            overflow: hidden;
            border: 1px solid var(--border-color);
            margin-bottom: 25px;
        }}
        th, td {{ padding: 12px 16px; text-align: left; }}
        th {{ background: #f1f5f9; font-size: 13px; text-transform: uppercase; color: var(--text-muted); }}
        tr:not(:last-child) td {{ border-bottom: 1px solid var(--border-color); }}

        .finding-card {{
            background: white;
            border-radius: 10px;
            border: 1px solid var(--border-color);
            margin-bottom: 20px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.04);
            overflow: hidden;
        }}
        .badge-crit-border {{ border-left: 6px solid var(--crit); }}
        .badge-high-border {{ border-left: 6px solid var(--high); }}
        .badge-med-border {{ border-left: 6px solid var(--med); }}
        .badge-low-border {{ border-left: 6px solid var(--low); }}
        .badge-info-border {{ border-left: 6px solid var(--info); }}

        .finding-header {{
            padding: 15px 20px;
            background: #f8fafc;
            border-bottom: 1px solid var(--border-color);
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        .finding-id {{ font-weight: 800; font-size: 15px; margin-right: 15px; }}
        .finding-service {{ color: var(--text-muted); font-weight: 600; margin-right: 15px; }}
        .finding-file {{ color: var(--text-muted); font-family: monospace; font-size: 13px; }}

        .badge {{
            padding: 4px 10px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: 700;
            color: white;
        }}
        .badge-crit {{ background-color: var(--crit); }}
        .badge-high {{ background-color: var(--high); }}
        .badge-med {{ background-color: var(--med); }}
        .badge-low {{ background-color: var(--low); }}
        .badge-info {{ background-color: var(--info); }}

        .finding-body {{ padding: 20px; }}
        .meta-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 10px;
            margin-bottom: 15px;
            background: #f8fafc;
            padding: 12px;
            border-radius: 6px;
        }}
        .tag {{ padding: 2px 8px; border-radius: 4px; font-weight: 600; font-size: 12px; }}
        .tag-web {{ background: #e0f2fe; color: #0369a1; }}
        .tag-api {{ background: #fdf4ff; color: #a21caf; }}
        .tag-cwe {{ background: #fef3c7; color: #b45309; }}
        .confidence {{ font-weight: 700; color: #0f172a; }}

        .code-box {{
            background: #0f172a;
            border-radius: 8px;
            padding: 15px;
            margin: 15px 0;
            overflow-x: auto;
        }}
        .code-title {{ color: #94a3b8; font-size: 12px; font-family: monospace; margin-bottom: 8px; }}
        pre {{ margin: 0; }}
        code {{ color: #e2e8f0; font-family: "Cascadia Code", Consolas, Monaco, monospace; font-size: 13px; }}

        .recommendation-box {{
            background: #ecfdf5;
            border: 1px solid #a7f3d0;
            border-radius: 6px;
            padding: 15px;
            color: #065f46;
        }}
        .recommendation-box p {{ margin: 5px 0 0 0; font-size: 14px; }}
        .unevaluated-list {{ background: white; padding: 20px 30px; border-radius: 8px; border: 1px solid var(--border-color); }}
        .unevaluated-list li {{ margin-bottom: 8px; font-size: 14px; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>VULNMINER &mdash; Informe Ejecutivo de Seguridad</h1>
            <p>Proyecto analizado: <strong>{project_name}</strong> | Fecha: {scan_date_str} | Motor SEMMA ML v1.0.0</p>
        </div>

        <div class="stats-grid">
            <div class="stat-card">
                <div class="label">Microservicios</div>
                <div class="value">{len(services)}</div>
            </div>
            <div class="stat-card">
                <div class="label">Archivos Analizados</div>
                <div class="value">{total_files}</div>
            </div>
            <div class="stat-card">
                <div class="label">Hallazgos Potenciales</div>
                <div class="value" style="color: {'var(--crit)' if len(findings) > 0 else 'var(--green)'};">{len(findings)}</div>
            </div>
            <div class="stat-card">
                <div class="label">Críticas + Altas</div>
                <div class="value" style="color: var(--crit);">{sev_counts['Crítica'] + sev_counts['Alta']}</div>
            </div>
        </div>

        <div class="severity-breakdown">
            <div class="sev-pill pill-crit">Crítica: {sev_counts['Crítica']}</div>
            <div class="sev-pill pill-high">Alta: {sev_counts['Alta']}</div>
            <div class="sev-pill pill-med">Media: {sev_counts['Media']}</div>
            <div class="sev-pill pill-low">Baja: {sev_counts['Baja']}</div>
            <div class="sev-pill pill-info">Informativa: {sev_counts['Informativa']}</div>
        </div>

        <div class="section-title">📦 Inventario de Microservicios Identificados</div>
        <table>
            <thead>
                <tr>
                    <th>Nombre del Microservicio</th>
                    <th>Framework / Arquitectura</th>
                    <th>Tecnologías / Lenguajes</th>
                    <th>Archivos Escaneados</th>
                </tr>
            </thead>
            <tbody>
                {''.join(services_rows)}
            </tbody>
        </table>

        <div class="section-title">🔍 Hallazgos Identificados y Clasificados</div>
        {''.join(findings_html) if findings_html else '<p>No se encontraron patrones de vulnerabilidad en el proyecto analizado.</p>'}

        <div class="section-title">📋 Categorías OWASP Declaradas como No Evaluadas</div>
        <div class="unevaluated-list">
            <ul>
                {''.join(unevaluated_rows)}
            </ul>
        </div>
    </div>
</body>
</html>
        """

        output_file.parent.mkdir(parents=True, exist_ok=True)
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(html_template)
