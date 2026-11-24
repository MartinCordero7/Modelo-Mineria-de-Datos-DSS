# VULNMINER 🛡️
## Herramienta Inteligente de Minería de Datos para la Clasificación de Vulnerabilidades en Arquitecturas de Microservicios

**Universidad de las Fuerzas Armadas ESPE**  
**Carrera:** Ingeniería en Software  
**Asignatura:** Desarrollo de Software Seguro (P2)  
**Docente:** Prof. Geovanny Cudco  
**Metodología:** SEMMA (*Sample, Explore, Modify, Model, Assess*)

---

## 1. Descripción General del Proyecto

**VULNMINER** es una solución de software funcional, modular y científicamente reproducible orientada al análisis estático inteligente de seguridad en arquitecturas de microservicios. A diferencia de las herramientas tradicionales basadas únicamente en reglas estáticas o expresiones regulares fijas, VULNMINER incorpora un **núcleo de Aprendizaje Automático Supervisado** entrenado bajo la metodología **SEMMA**.

La herramienta es capaz de descubrir automáticamente los microservicios que componen un proyecto, inspeccionar sus archivos fuente (Python, JavaScript/TypeScript) y de configuración (`docker-compose.yml`, `Dockerfile`, `application.yml`), extraer vectores de características sintáctico-léxicas y clasificar los posibles hallazgos conforme a:
- **OWASP Top 10:2025** (Riesgos principales en aplicaciones web).
- **OWASP API Security Top 10:2023** (Vulnerabilidades críticas en interfaces de programación).

> **Aviso de Restricción Fundamental:** VULNMINER **no utiliza Modelos de Lenguaje Grandes (LLM)** ni delega predicciones a servicios externos. Todo el proceso predictivo es computado localmente por modelos entrenados y serializados con Scikit-learn y Joblib.

---

## 2. Arquitectura del Sistema

El proyecto está dividido en dos subsistemas independientes pero perfectamente integrados:

```mermaid
flowchart TD
    subgraph SubsistemaA ["COMPONENTE A: MINERÍA DE DATOS (SEMMA)"]
        D1[Fase 1: Sample - NIST SARD, OWASP, CVEs] --> D2[Fase 2: Explore - EDA y Distribuciones]
        D2 --> D3[Fase 3: Modify - Code Normalizer + FeatureUnion]
        D3 --> D4[Fase 4: Model - Logistic Regression vs Random Forest]
        D4 --> D5[Fase 5: Assess - Evaluación en Test Set Independiente]
        D5 --> Serial[models/*.joblib]
    end

    subgraph SubsistemaB ["COMPONENTE B: HERRAMIENTA CLI (vulnminer)"]
        CLI[vulnminer scan path] --> Disc[Discovery: Detección de Microservicios]
        Disc --> Analyzers[Analyzers: Python AST, JS, Configs]
        Analyzers --> Units[Unidades de Código y Ubicaciones]
        Units --> Inference[Inference Engine: Inferencia sin reentrenar]
        Serial -.-> Inference
        Inference --> Sev[Motor de Severidad & CWE-OWASP Mapping]
        Sev --> Rep[Reporting: Consola Rich, JSON, HTML Standalone]
    end
```

---

## 3. Requisitos del Sistema e Instalación

### Requisitos Previos
- Python 3.11 o superior.
- Git.
- `uv` (recomendado) o `pip`.

### Instalación Rápida con `uv`
```bash
# Clonar o situarse en el directorio del proyecto
cd Mineria

# Crear entorno virtual aislado
uv venv .venv

# Activar entorno virtual
# En Windows (PowerShell):
.venv\Scripts\Activate.ps1
# En Linux / macOS:
# source .venv/bin/activate

# Instalar dependencias e instalar vulnminer en modo editable
uv pip install -r requirements.txt -e .
```

---

## 4. Estructura del Repositorio

```text
VULNMINER/
├── README.md                           # Documentación principal
├── requirements.txt                    # Dependencias del proyecto
├── pyproject.toml                      # Empaquetado oficial pip
├── data/
│   ├── processed/                      # dataset_vulnminer.csv (620 registros), train/val/test
│   └── metadata/                       # Diccionario de datos y registro de fuentes
├── notebooks/                          # Cuadernos interactivos SEMMA ejecutables
│   ├── 01_sample.ipynb                 # Muestreo, limpieza y split por proyectos
│   ├── 02_explore.ipynb                # Análisis exploratorio y 5 figuras obligatorias
│   ├── 03_modify.ipynb                 # Extracción léxico-sintáctica y FeatureUnion
│   ├── 04_model.ipynb                  # Comparación de modelos supervisados
│   └── 05_assess.ipynb                 # Evaluación en Test Set independiente
├── models/                             # Artefactos serializados (inmutables)
│   ├── binary_classifier.joblib        # Modelo Binario (Random Forest)
│   ├── multilabel_classifier.joblib    # Modelo Multietiqueta (Logistic Regression)
│   └── model_metadata.json             # Metadatos del entrenamiento
├── src/vulnminer/                      # Código fuente modular
│   ├── cli/                            # Interfaz CLI con Typer y Rich
│   ├── discovery/                      # Descubrimiento automático de microservicios
│   ├── analyzers/                      # Analizadores sintácticos sin ejecución
│   ├── ml/                             # Pipeline de transformación e inferencia
│   ├── classification/                 # Catálogo OWASP, matriz CWE y severidad
│   └── reporting/                      # Generadores de consola, JSON y HTML
├── mappings/                           # Tablas oficiales CWE <-> OWASP 2025 & API 2023
├── reports/                            # Destino de reportes (analisis.json, analisis.html)
├── tests/                              # Suite de pruebas automatizadas Pytest
│   └── fixtures/proyecto-microservicios/ # Microservicios de prueba controlados
└── docs/                               # Informe técnico SEMMA y manual de usuario
```

---

## 5. Uso de la Herramienta CLI

La herramienta se ejecuta desde la raíz de cualquier proyecto de microservicios:

```bash
vulnminer scan [PATH] --standards owasp2025,api2023 --format json,html --output ./reports
```

### Opciones Disponibles
- `PATH`: Directorio raíz del proyecto a escanear (por defecto `.`).
- `--standards, -s`: Estándares de seguridad a evaluar (por defecto `owasp2025,api2023`).
- `--format, -f`: Formatos de reporte de salida: `json`, `html` o `json,html`.
- `--output, -o`: Directorio destino de los reportes (por defecto `./reports`).

### Ejemplo de Escaneo sobre los Microservicios de Prueba
```bash
vulnminer scan tests/fixtures/proyecto-microservicios --format json,html --output ./reports
```

---

## 6. Resultados Experimentales (Metodología SEMMA)

El dataset fue compilado con **620 registros reales y trazables** (400 vulnerables y 220 seguros/remediados) particionado mediante `GroupShuffleSplit` por proyecto para prevenir *data leakage* (70% Train, 15% Val, 15% Test).

### Desempeño en Test Set Independiente (98 registros nunca antes vistos)
| Componente / Modelo | Algoritmo Seleccionado | Métrica | Valor Obtenido |
| :--- | :--- | :--- | :--- |
| **Nivel 1: Detección Binaria** | Random Forest | **Accuracy** | **89.80%** |
| | | **Precision** | **88.64%** |
| | | **Recall** | **100.00%** |
| | | **F1-Score** | **93.98%** |
| | | **ROC-AUC** | **96.15%** |
| **Nivel 2: Clasificador Multietiqueta** | Logistic Regression | **Hamming Loss** | **0.0078** |
| | | **Micro F1-Score** | **96.60%** |
| | | **Macro F1-Score** | **67.21%** |

### Cobertura Demostrable de Categorías OWASP
- **OWASP Top 10:2025 (6 categorías cubiertas activamente):**
  - `A01:2025` - Broken Access Control
  - `A02:2025` - Security Misconfiguration
  - `A04:2025` - Cryptographic Failures
  - `A05:2025` - Injection
  - `A07:2025` - Authentication Failures
  - `A10:2025` - Mishandling of Exceptional Conditions
- **OWASP API Security Top 10:2023 (5 categorías cubiertas activamente):**
  - `API1:2023` - Broken Object Level Authorization (BOLA)
  - `API2:2023` - Broken Authentication
  - `API3:2023` - Broken Object Property Level Authorization (Mass Assignment)
  - `API7:2023` - Server-Side Request Forgery (SSRF)
  - `API8:2023` - Security Misconfiguration
- **Categorías Declaradas como No Evaluadas:** `A03:2025` (Supply Chain), `API4:2023` (Rate Limiting), `API6:2023` (Business Flows) y `API9:2023` (Inventory), al requerir telemetría dinámica en runtime.

---

## 7. Ejecución de Pruebas Automatizadas

```bash
pytest -v
```
Todas las pruebas unitarias y de integración (analizadores, discovery, ML pipeline, inferencia, CLI) se ejecutan con éxito.
