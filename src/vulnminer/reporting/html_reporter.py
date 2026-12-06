"""
Generador de reportes HTML autónomos, profesionales e interactivos para VULNMINER.
Diseñado sin dependencias externas para visualización local sin conexión,
incluyendo gráficos estadísticos SVG integrados y filtrado interactivo.
"""

import html
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple

from vulnminer.analyzers.base import CodeFindingUnit
from vulnminer.discovery.service_detector import MicroserviceInfo
from vulnminer.reporting.json_reporter import write_report


SEVERITY_ORDER = ("Crítica", "Alta", "Media", "Baja", "Informativa")

SEVERITY_COLORS = {
    "Crítica": "#ef4444",
    "Alta": "#f97316",
    "Media": "#f59e0b",
    "Baja": "#3b82f6",
    "Informativa": "#64748b",
}

SEVERITY_BADGE_CLASSES = {
    "Crítica": "badge-crit",
    "Alta": "badge-high",
    "Media": "badge-med",
    "Baja": "badge-low",
    "Informativa": "badge-info",
}


class HtmlReporter:
    """Genera reportes HTML autónomos con tablero estadístico SVG y hallazgos filtrables."""

    def _build_donut_svg(self, sev_counts: Dict[str, int], total: int) -> str:
        """Construye un gráfico de dona SVG autónomo para la distribución de severidad."""
        radius = 62
        circumference = 2 * 3.141592653589793 * radius
        segments: List[str] = []
        legend_items: List[str] = []

        if total == 0:
            segments.append(
                f'<circle cx="90" cy="90" r="{radius}" fill="transparent" '
                f'stroke="#10b981" stroke-width="24"></circle>'
            )
            legend_items.append(
                '<div class="legend-row">'
                '<span class="legend-label"><span class="dot" style="background:#10b981"></span>Sin hallazgos</span>'
                '<span class="legend-val">0 (100%)</span>'
                "</div>"
            )
        else:
            offset = 0.0
            for sev in SEVERITY_ORDER:
                count = sev_counts.get(sev, 0)
                pct = (count / total) * 100
                color = SEVERITY_COLORS[sev]
                if count > 0:
                    seg_len = (count / total) * circumference
                    segments.append(
                        f'<circle cx="90" cy="90" r="{radius}" fill="transparent" '
                        f'stroke="{color}" stroke-width="24" '
                        f'stroke-dasharray="{seg_len:.2f} {circumference:.2f}" '
                        f'stroke-dashoffset="-{offset:.2f}" '
                        f'transform="rotate(-90 90 90)">'
                        f"<title>{html.escape(sev)}: {count} ({pct:.1f}%)</title>"
                        f"</circle>"
                    )
                    offset += seg_len

                legend_items.append(
                    f'<div class="legend-row">'
                    f'<span class="legend-label"><span class="dot" style="background:{color}"></span>{html.escape(sev)}</span>'
                    f'<span class="legend-val">{count} ({pct:.1f}%)</span>'
                    f"</div>"
                )

        return f"""
        <div class="chart-card">
            <div class="chart-header">
                <h3>Distribución por Severidad</h3>
                <span class="chart-sub">Proporción de riesgo sobre {total} hallazgos</span>
            </div>
            <div class="donut-layout">
                <svg class="donut-svg" viewBox="0 0 180 180" role="img" aria-label="Gráfico de distribución por severidad">
                    <circle cx="90" cy="90" r="{radius}" fill="transparent" stroke="#f1f5f9" stroke-width="24"></circle>
                    {''.join(segments)}
                    <text x="90" y="85" text-anchor="middle" class="donut-total">{total}</text>
                    <text x="90" y="105" text-anchor="middle" class="donut-caption">Hallazgos</text>
                </svg>
                <div class="donut-legend">
                    {''.join(legend_items)}
                </div>
            </div>
        </div>
        """

    def _build_hbar_chart(
        self,
        title: str,
        subtitle: str,
        items: List[Tuple[str, int, str]],
        empty_message: str = "Sin datos registrados en esta categoría.",
    ) -> str:
        """Renderiza un gráfico reutilizable de barras horizontales mediante SVG/CSS."""
        if not items or all(count == 0 for _, count, _ in items):
            body = f'<p class="chart-empty">{html.escape(empty_message)}</p>'
        else:
            max_val = max(count for _, count, _ in items) or 1
            total_sum = sum(count for _, count, _ in items) or 1
            rows: List[str] = []
            for label, count, color in items:
                width_pct = (count / max_val) * 100
                share_pct = (count / total_sum) * 100
                safe_label = html.escape(label)
                rows.append(
                    f"""
                    <div class="hbar-row">
                        <div class="hbar-meta">
                            <span class="hbar-label" title="{safe_label}">{safe_label}</span>
                            <span class="hbar-count">{count} <small>({share_pct:.1f}%)</small></span>
                        </div>
                        <div class="hbar-track">
                            <div class="hbar-fill" style="width: {width_pct:.1f}%; background-color: {color};"></div>
                        </div>
                    </div>
                    """
                )
            body = f'<div class="hbar-list">{"".join(rows)}</div>'

        return f"""
        <div class="chart-card">
            <div class="chart-header">
                <h3>{html.escape(title)}</h3>
                <span class="chart-sub">{html.escape(subtitle)}</span>
            </div>
            {body}
        </div>
        """

    def _compute_confidence_buckets(self, findings: List[CodeFindingUnit]) -> List[Tuple[str, int, str]]:
        """Agrupa las puntuaciones de confianza del modelo ML en rangos estadísticos."""
        buckets = [
            ("90% - 100% (Muy Alta)", 0, "#dc2626"),
            ("80% - 89.9% (Alta)", 0, "#f97316"),
            ("65% - 79.9% (Moderada)", 0, "#f59e0b"),
            ("50% - 64.9% (Límite)", 0, "#3b82f6"),
            ("< 50% (Heurística Config)", 0, "#64748b"),
        ]
        counts = [0, 0, 0, 0, 0]
        for f in findings:
            pct = f.confidence * 100.0
            if pct >= 90.0:
                counts[0] += 1
            elif pct >= 80.0:
                counts[1] += 1
            elif pct >= 65.0:
                counts[2] += 1
            elif pct >= 50.0:
                counts[3] += 1
            else:
                counts[4] += 1

        return [(label, counts[i], color) for i, (label, _, color) in enumerate(buckets)]

    def _compute_top_counts(
        self, values: List[str], color: str, limit: int = 6
    ) -> List[Tuple[str, int, str]]:
        """Cuenta ocurrencias de etiquetas y retorna los elementos más frecuentes."""
        freq: Dict[str, int] = {}
        for v in values:
            freq[v] = freq.get(v, 0) + 1
        ordered = sorted(freq.items(), key=lambda x: (-x[1], x[0]))[:limit]
        return [(k, v, color) for k, v in ordered]

    def _build_charts_dashboard(
        self,
        services: List[MicroserviceInfo],
        findings: List[CodeFindingUnit],
        sev_counts: Dict[str, int],
    ) -> str:
        """Genera la cuadrícula 2x2 de gráficos estadísticos del escaneo."""
        donut_chart = self._build_donut_svg(sev_counts, len(findings))

        svc_counts: Dict[str, int] = {s.name: 0 for s in services}
        for f in findings:
            svc_counts[f.service_name] = svc_counts.get(f.service_name, 0) + 1
        svc_items = [
            (name, count, "#0ea5e9" if count > 0 else "#cbd5e1")
            for name, count in sorted(svc_counts.items(), key=lambda x: (-x[1], x[0]))[:8]
        ]
        svc_chart = self._build_hbar_chart(
            title="Hallazgos por Microservicio",
            subtitle="Distribución de alertas detectadas por componente",
            items=svc_items,
            empty_message="Ningún microservicio registró hallazgos.",
        )

        # Categorías CWE y OWASP combinadas para visualizar el perfil técnico
        cat_labels: List[str] = []
        for f in findings:
            tags = [tag for tag in [f.cwe_id, *f.owasp_web_categories, *f.owasp_api_categories] if tag]
            cat_labels.append(" · ".join(tags) if tags else "Sin categoría")
        cat_items = self._compute_top_counts(cat_labels, color="#6366f1", limit=6)
        cat_chart = self._build_hbar_chart(
            title="Top Debilidades (CWE / OWASP)",
            subtitle="Frecuencia por clasificación técnica y estándar",
            items=cat_items,
            empty_message="No se clasificaron debilidades CWE/OWASP.",
        )

        conf_items = self._compute_confidence_buckets(findings)
        conf_chart = self._build_hbar_chart(
            title="Confianza del Modelo ML (SEMMA)",
            subtitle="Distribución probabilística de las predicciones",
            items=conf_items,
            empty_message="Sin predicciones evaluadas.",
        )

        return f"""
        <div class="section-title">📈 Análisis Estadístico y Visualización de Riesgos</div>
        <div class="charts-grid">
            {donut_chart}
            {svc_chart}
            {cat_chart}
            {conf_chart}
        </div>
        """

    def _build_finding_card(self, finding: CodeFindingUnit) -> str:
        """Construye la tarjeta HTML individual de un hallazgo con atributos de filtrado."""
        badge_class = SEVERITY_BADGE_CLASSES.get(finding.severity, "badge-info")
        data = finding.to_dict()
        file_name = data["file"]
        owasp_web = ", ".join(data["owasp_web_categories"]) or "Sin asignar"
        owasp_api = ", ".join(data["owasp_api_categories"]) or "Sin asignar"
        cwe = finding.cwe_id or "Sin determinar"
        evidence = data["evidence"]
        search_blob = f"{finding.service_name} {file_name} {cwe} {owasp_web} {owasp_api} {evidence}".lower()

        return f"""
        <div class="finding-card {badge_class}-border"
             data-severity="{html.escape(finding.severity, quote=True)}"
             data-service="{html.escape(finding.service_name, quote=True)}"
             data-status="{html.escape(finding.verification_status, quote=True)}"
             data-categories="{html.escape(' '.join(finding.category_scores), quote=True)}"
             data-search="{html.escape(search_blob, quote=True)}">
            <div class="finding-header">
                <div>
                    <span class="finding-id">HALLAZGO {html.escape(data['id'])}</span>
                    <span class="finding-service">📦 {html.escape(finding.service_name)}</span>
                    <span class="finding-file">📄 {html.escape(file_name)}:{finding.line_start}</span>
                </div>
                <span class="badge {badge_class}">{html.escape(finding.severity)}</span>
            </div>
            <div class="finding-body">
                <div class="meta-grid">
                    <div><strong>OWASP Web:</strong> <span class="tag tag-web">{html.escape(owasp_web)}</span></div>
                    <div><strong>OWASP API:</strong> <span class="tag tag-api">{html.escape(owasp_api)}</span></div>
                    <div><strong>CWE:</strong> <span class="tag tag-cwe">{html.escape(cwe)}</span></div>
                    <div><strong>Puntuación ML:</strong> <span class="confidence">{finding.confidence:.3f}</span></div>
                </div>
                <p>{html.escape(finding.problem_description)}</p>
                <p><strong>Evidencia técnica:</strong> {html.escape(evidence)}</p>
                <p><strong>Estado:</strong> <em>{html.escape(finding.verification_status)}</em> | <strong>Justificación de Severidad:</strong> {html.escape(finding.severity_justification)}</p>

                <div class="code-box">
                    <div class="code-title">Fragmento Analizado (Línea {finding.line_start} a {finding.line_end})</div>
                    <pre><code>{html.escape(data['code_snippet'])}</code></pre>
                </div>

                <div class="recommendation-box">
                    <strong>🛡️ Recomendación de Remediación:</strong>
                    <p>{html.escape(finding.recommendation)}</p>
                </div>
            </div>
        </div>
        """

    def generate_report(
        self,
        project_name: str,
        services: List[MicroserviceInfo],
        total_files: int,
        findings: List[CodeFindingUnit],
        output_file: Path,
        *,
        details=None,
    ):
        details = details or {}
        sev_counts = {sev: 0 for sev in SEVERITY_ORDER}
        for f in findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

        scan_date_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        charts_html = self._build_charts_dashboard(services, findings, sev_counts)
        findings_html = [self._build_finding_card(f) for f in findings]

        service_options = "".join(
            f'<option value="{html.escape(s.name, quote=True)}">{html.escape(s.name)}</option>'
            for s in services
        )

        services_rows = [
            f"""
            <tr>
                <td><strong>{html.escape(s.name)}</strong></td>
                <td>{html.escape(s.framework)}</td>
                <td>{html.escape(', '.join(sorted(s.detected_languages)))}</td>
                <td>{len(s.files)}</td>
            </tr>
            """
            for s in services
        ]

        unevaluated = details.get("unevaluated_categories", [])
        omitted = details.get("omitted_items", [])
        errors = details.get("analysis_errors", [])
        diagnostics = "".join(
            f"<li>{html.escape(item['file'])} · {html.escape(item['reason'])}</li>"
            for item in [*errors, *omitted]
        )
        unevaluated_rows = [
            f"""
            <li>
                <strong>{html.escape(u['id'])} - {html.escape(u['name'])}</strong>:
                <span class="text-muted">{html.escape(u.get('reason', 'Requiere telemetría o auditoría externa.'))}</span>
            </li>
            """
            for u in unevaluated
        ]

        filter_bar_html = ""
        if findings:
            values = [sorted({value for f in findings for value in f.category_scores}),
                      sorted({f.verification_status for f in findings})]
            category_options, status_options = (
                "".join(f'<option>{html.escape(value)}</option>' for value in group)
                for group in values
            )
            filter_bar_html = f"""
            <div class="filter-bar">
                <input type="text" id="filterSearch" class="filter-input" placeholder="Buscar por archivo, CWE, OWASP o evidencia...">
                <select id="filterSeverity" class="filter-select">
                    <option value="ALL">Todas las severidades</option>
                    <option value="Crítica">Crítica</option>
                    <option value="Alta">Alta</option>
                    <option value="Media">Media</option>
                    <option value="Baja">Baja</option>
                    <option value="Informativa">Informativa</option>
                </select>
                <select id="filterService" class="filter-select">
                    <option value="ALL">Todos los microservicios</option>
                    {service_options}
                </select>
                <select id="filterCategory" class="filter-select">
                    <option value="ALL">Todas las categorías</option>
                    {category_options}
                </select>
                <select id="filterStatus" class="filter-select">
                    <option value="ALL">Todos los estados</option>
                    {status_options}
                </select>
                <span id="filterCounter" class="filter-counter">Mostrando {len(findings)} de {len(findings)}</span>
            </div>
            """

        html_template = f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VULNMINER - Reporte de Seguridad: {html.escape(project_name)}</title>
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
        * {{ box-sizing: border-box; }}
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
            margin-bottom: 20px;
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
            flex-wrap: wrap;
            gap: 10px;
            margin-bottom: 25px;
        }}
        .sev-pill {{
            flex: 1;
            min-width: 140px;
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

        /* Dashboard de Gráficos Estadísticos */
        .charts-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(460px, 1fr));
            gap: 18px;
            margin-bottom: 25px;
        }}
        .chart-card {{
            background: var(--card-bg);
            border: 1px solid var(--border-color);
            border-radius: 10px;
            padding: 20px 22px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.05);
        }}
        .chart-header {{ margin-bottom: 16px; }}
        .chart-header h3 {{ margin: 0; font-size: 16px; color: var(--text-main); }}
        .chart-sub {{ font-size: 12px; color: var(--text-muted); }}

        .donut-layout {{
            display: flex;
            align-items: center;
            gap: 24px;
            flex-wrap: wrap;
        }}
        .donut-svg {{
            width: 170px;
            height: 170px;
            flex-shrink: 0;
        }}
        .donut-total {{
            font-size: 26px;
            font-weight: 800;
            fill: var(--text-main);
        }}
        .donut-caption {{
            font-size: 11px;
            font-weight: 600;
            fill: var(--text-muted);
            text-transform: uppercase;
        }}
        .donut-legend {{
            flex: 1;
            min-width: 190px;
            display: flex;
            flex-direction: column;
            gap: 8px;
        }}
        .legend-row {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            font-size: 13px;
            padding: 4px 8px;
            background: #f8fafc;
            border-radius: 6px;
        }}
        .legend-label {{ display: flex; align-items: center; gap: 8px; font-weight: 600; }}
        .legend-val {{ font-weight: 700; color: var(--text-main); }}
        .dot {{ width: 10px; height: 10px; border-radius: 50%; display: inline-block; }}

        .hbar-list {{ display: flex; flex-direction: column; gap: 11px; }}
        .hbar-row {{ display: flex; flex-direction: column; gap: 4px; }}
        .hbar-meta {{
            display: flex;
            justify-content: space-between;
            font-size: 13px;
            gap: 10px;
        }}
        .hbar-label {{
            font-weight: 600;
            color: var(--text-main);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
            max-width: 75%;
        }}
        .hbar-count {{ font-weight: 700; color: var(--text-main); white-space: nowrap; }}
        .hbar-count small {{ font-weight: 500; color: var(--text-muted); }}
        .hbar-track {{
            width: 100%;
            height: 10px;
            background: #f1f5f9;
            border-radius: 999px;
            overflow: hidden;
        }}
        .hbar-fill {{
            height: 100%;
            border-radius: 999px;
            transition: width 0.3s ease;
        }}
        .chart-empty {{ color: var(--text-muted); font-size: 13px; font-style: italic; }}

        /* Tabla de Microservicios */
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

        /* Barra de Filtros Interactivos */
        .filter-bar {{
            display: flex;
            flex-wrap: wrap;
            gap: 12px;
            align-items: center;
            background: white;
            padding: 14px 18px;
            border-radius: 10px;
            border: 1px solid var(--border-color);
            margin-bottom: 20px;
        }}
        .filter-input {{
            flex: 1;
            min-width: 240px;
            padding: 8px 12px;
            border: 1px solid var(--border-color);
            border-radius: 6px;
            font-size: 14px;
        }}
        .filter-select {{
            padding: 8px 12px;
            border: 1px solid var(--border-color);
            border-radius: 6px;
            font-size: 14px;
            background: white;
        }}
        .filter-counter {{
            font-size: 13px;
            font-weight: 600;
            color: var(--text-muted);
            margin-left: auto;
        }}

        /* Tarjetas de Hallazgos */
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

        @media (max-width: 600px) {{
            .charts-grid {{ grid-template-columns: 1fr; }}
            body {{ padding: 15px; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>VULNMINER &mdash; Informe Ejecutivo de Seguridad</h1>
            <p>Proyecto analizado: <strong>{html.escape(project_name)}</strong> | Fecha: {scan_date_str} | Modelo {html.escape(details.get('model_version', 'Sin versión'))}</p>
            <p>Estándares: {html.escape(', '.join(details.get('standards', [])))}</p>
        </div>

        <div class="stats-grid">
            <div class="stat-card">
                <div class="label">Microservicios</div>
                <div class="value">{sum(s.role == 'servicio' for s in services)}</div>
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

        {charts_html}

        <details>
            <summary>Alcance y diagnósticos</summary>
            <p>{details.get('files_skipped', 0)} archivos omitidos · {len(errors)} errores de análisis ·
                {details.get('duration_seconds', 0):.3f} s</p>
            <p>Lenguajes sin análisis: {html.escape(', '.join(details.get('languages_not_supported', [])) or 'Ninguno identificado')}</p>
            <p>{details.get('findings_categorized', 0)} hallazgos con categoría ·
                {details.get('findings_pending_review', 0)} pendientes de revisión</p>
            <ul>{diagnostics}</ul>
        </details>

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
        {filter_bar_html}
        <div id="findingsList">
            {''.join(findings_html) if findings_html else '<p>No se encontraron patrones de vulnerabilidad en el proyecto analizado.</p>'}
        </div>

        <div class="section-title">📋 Categorías OWASP Declaradas como No Evaluadas</div>
        <div class="unevaluated-list">
            <ul>
                {''.join(unevaluated_rows)}
            </ul>
        </div>
    </div>

    <script>
        (function() {{
            const searchInput = document.getElementById('filterSearch');
            const sevSelect = document.getElementById('filterSeverity');
            const svcSelect = document.getElementById('filterService');
            const categorySelect = document.getElementById('filterCategory');
            const statusSelect = document.getElementById('filterStatus');
            const counter = document.getElementById('filterCounter');
            const cards = Array.from(document.querySelectorAll('.finding-card'));
            if (!cards.length || !searchInput || !sevSelect || !svcSelect) return;

            function applyFilters() {{
                const term = searchInput.value.trim().toLowerCase();
                const sev = sevSelect.value;
                const svc = svcSelect.value;
                let visible = 0;

                cards.forEach(card => {{
                    const matchSev = (sev === 'ALL') || (card.dataset.severity === sev);
                    const matchSvc = (svc === 'ALL') || (card.dataset.service === svc);
                    const matchText = !term || (card.dataset.search || '').includes(term);
                    const matchStatus = statusSelect.value === 'ALL' || card.dataset.status === statusSelect.value;
                    const matchCategory = categorySelect.value === 'ALL' || card.dataset.categories.split(' ').includes(categorySelect.value);
                    const show = matchSev && matchSvc && matchText && matchStatus && matchCategory;
                    card.style.display = show ? 'block' : 'none';
                    if (show) visible += 1;
                }});

                if (counter) {{
                    counter.textContent = `Mostrando ${{visible}} de ${{cards.length}}`;
                }}
            }}

            searchInput.addEventListener('input', applyFilters);
            sevSelect.addEventListener('change', applyFilters);
            svcSelect.addEventListener('change', applyFilters);
            categorySelect.addEventListener('change', applyFilters);
            statusSelect.addEventListener('change', applyFilters);
        }})();
    </script>
</body>
</html>
"""

        write_report(output_file, html_template)
