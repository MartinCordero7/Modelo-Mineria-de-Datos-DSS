# MANUAL DE USUARIO: VULNMINER 🛡️
## Guía de Instalación, Escaneo y Visualización de Reportes

**Universidad de las Fuerzas Armadas ESPE**  
**Herramienta:** VULNMINER v1.0.0

---

## 1. Requisitos Previos

Antes de ejecutar VULNMINER, asegúrese de contar con:
- Python 3.11 o superior.
- Git.
- Entorno de terminal (PowerShell en Windows, Bash o Zsh en Linux/macOS).

---

## 2. Instalación y Puesta en Marcha

Desde el directorio raíz de la herramienta:

```bash
# 1. Crear el entorno virtual con Python
python -m venv .venv
# O mediante uv si está instalado:
# uv venv .venv

# 2. Activar el entorno virtual
# En Windows:
.venv\Scripts\Activate.ps1
# En Linux / macOS:
# source .venv/bin/activate

# 3. Instalar las dependencias y registrar la CLI
pip install -r requirements.txt -e .
```

Verifique la instalación ejecutando:
```bash
vulnminer version
```
Salida esperada:
```text
VULNMINER versión 1.0.0
Estándares soportados: OWASP Top 10:2025, OWASP API Security Top 10:2023
```

---

## 3. Escaneo de Proyectos de Microservicios

VULNMINER puede ejecutarse desde la raíz de cualquier proyecto de microservicios:

### Sintaxis Principal
```bash
vulnminer scan [RUTA_DEL_PROYECTO] --standards owasp2025,api2023 --format json,html --output ./reports
```

### Parámetros y Opciones
| Parámetro / Flag | Descripción | Valor por Defecto |
| :--- | :--- | :--- |
| `path` (posicional) | Directorio raíz del proyecto a escanear. | `.` (directorio actual) |
| `--standards, -s` | Estándares de seguridad a evaluar. | `owasp2025,api2023` |
| `--format, -f` | Formatos de salida separados por comas (`json`, `html`). | `json,html` |
| `--output, -o` | Carpeta de destino de los reportes generados. | `./reports` |

---

## 4. Ejemplos Prácticos de Ejecución

### 4.1 Escaneo del Proyecto Demostrativo de Microservicios
Para validar el funcionamiento sobre el proyecto de microservicios multitecnología provisto en el laboratorio:

```bash
vulnminer scan tests/fixtures/proyecto-microservicios --format json,html --output ./reports
```

### Salida en Consola:
1. **Resumen de Descubrimiento:** Muestra la lista de microservicios descubiertos (`api-gateway`, `user-service`, `order-service`, `product-service`), tecnologías y conteo de archivos.
2. **Paneles de Hallazgos:** Cada hallazgo incluye:
   - Identificador (`HALLAZGO 001`, `HALLAZGO 002`, etc.).
   - Servicio responsable, archivo y número de línea exacto.
   - Categorías aplicables de **OWASP Top 10:2025** y **OWASP API Security 2023**.
   - Identificador **CWE** asociado.
   - Nivel de confianza del modelo de Machine Learning (0.00 a 1.00).
   - Nivel de severidad técnica independiente (Crítica, Alta, Media, Baja, Informativa) y su justificación.
   - Recomendación formal de remediación.

---

## 5. Inspección de Reportes Generados

Tras finalizar el escaneo, se generan dos archivos en la carpeta de salida (por defecto `./reports`):

### 5.1 Reporte HTML Interactivo (`reports/analisis.html`)
- Es un archivo completamente autónomo (*standalone*) con estilos CSS embebidos, que no requiere conexión a internet para visualizarse.
- **Cómo abrirlo:**
  - En Windows: `start reports/analisis.html` o doble clic en el archivo.
  - En Linux: `xdg-open reports/analisis.html`
  - En macOS: `open reports/analisis.html`
- **Contenido visual:**
  - Tarjetas de resumen ejecutivo (total de microservicios, archivos analizados, hallazgos).
  - Píldoras de distribución por severidad.
  - Tabla de inventario de microservicios y lenguajes detectados.
  - Tarjetas detalladas de hallazgos con fragmento de código resaltado.
  - Sección de categorías OWASP declaradas explícitamente como No Evaluadas.

### 5.2 Reporte JSON Estructurado (`reports/analisis.json`)
Ideal para integración con pipelines de integración continua (CI/CD) o herramientas de gestión de vulnerabilidades:
```json
{
  "project_name": "proyecto-microservicios",
  "scan_date": "2026-11-24T...",
  "model_version": "1.0.0",
  "microservices_identified": [ ... ],
  "files_analyzed": 5,
  "languages_detected": ["dockerfile", "javascript", "python", "yaml"],
  "total_findings": 9,
  "summary_by_severity": { "Crítica": 3, "Alta": 5, "Media": 1 },
  "summary_by_category": { ... },
  "findings": [ ... ]
}
```

---

## 6. Reproducción del Entrenamiento SEMMA y Notebooks

Si el docente o evaluador desea auditar y reproducir las cinco fases de la metodología SEMMA:

```bash
# Ejecutar entrenamiento y evaluación por lotes desde terminal
python training/train_models.py

# Iniciar Jupyter Notebook para revisar los cuadernos interactivos
jupyter notebook notebooks/
```
Los cinco cuadernos disponibles son:
1. `notebooks/01_sample.ipynb` - Muestreo, deduplicación y partición libre de data leakage.
2. `notebooks/02_explore.ipynb` - Análisis exploratorio y 5 gráficos interpretados.
3. `notebooks/03_modify.ipynb` - Transformación léxico-sintáctica y pipeline Scikit-Learn.
4. `notebooks/04_model.ipynb` - Entrenamiento y comparativa Random Forest vs. Regresión Logística.
5. `notebooks/05_assess.ipynb` - Evaluación final en Test Set independiente y matriz de confusión.
