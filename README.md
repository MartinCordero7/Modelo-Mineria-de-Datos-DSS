# VULNMINER

Laboratorio de Desarrollo de Software Seguro · Ingeniería en Software · Universidad de las Fuerzas Armadas ESPE.

VULNMINER analiza código y configuración de microservicios con un clasificador binario supervisado y un segundo nivel multietiqueta. La CLI funciona localmente con pesos empaquetados y examina Python, JavaScript, TypeScript, configuración declarativa y contratos OpenAPI. Los reportes registran posibles hallazgos que requieren verificación.

## Instalación y escaneo

Se verificó con CPython 3.13.13. El paquete requiere Python 3.11 o posterior y usa la misma versión de scikit-learn con la que se entrenaron los artefactos, **1.9.1**.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install .
vulnminer version
cd ruta/al/proyecto-microservicios
vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes
```

En Linux o macOS, active el entorno con `source .venv/bin/activate`. También puede instalar el wheel generado con `python -m pip wheel --no-deps --wheel-dir dist .` y `python -m pip install dist/vulnminer-2.0.0-py3-none-any.whl`. La instalación desde wheel se probó en un entorno limpio y el comando se ejecutó desde las raíces de dos proyectos. [Manual y demostración](docs/manual_usuario.md).

## Resultados

El corpus ampliado contiene **522 registros**, con **158 negativos de referencia**. La prueba reservada de 61 unidades dio precisión **0,633**, recall **1,000**, F1 binario **0,776** y macro-F1 **0,429**. El modelo marcó 22 de 23 negativos como posibles problemas. El micro-F1 multietiqueta fue **0,598**. [Dataset](docs/DATASET.md) · [Evaluación](docs/MODEL_EVALUATION.md).

La demostración en un proyecto de cuatro servicios corroboró cuatro categorías web y dos API en sus casos anotados. La prueba de integración de TypeScript demuestra adicionalmente A05. El catálogo contiene las veinte categorías y la matriz distingue resultados observados de categorías pendientes. [Cobertura](docs/OWASP_COVERAGE.md) · [Validación externa](docs/EXTERNAL_VALIDATION.md).

## Reproducción

Desde el repositorio, instale `python -m pip install -e ".[dev]"`. Descargue los dos CSV indicados en el documento del dataset y guárdelos en `data/local/sources`. El corpus ampliado queda en esa área local para evitar redistribuir extractos de terceros sin revisar sus licencias originales.

```bash
python -m training.build_dataset --zenodo-dir data/local/sources
python -m training.train_models --data-dir data/local
python -m training.create_notebooks --execute
python -m pytest --cov=vulnminer --cov-report=term
```

Los cinco cuadernos ejecutados se conservan en [notebooks](notebooks/). Las huellas enlazan el corpus, las particiones y los artefactos que utiliza la CLI. El corpus controlado versionado en `data/processed/` contiene 57 casos y se puede reconstruir sin descargas mediante `python -m training.build_dataset`. [Análisis de independencia](docs/DATA_LEAKAGE_ANALYSIS.md).

## Documentación del laboratorio

- [Auditoría inicial](docs/AUDITORIA_INICIAL.md) y [matriz RF01–RF10](docs/MATRIZ_CUMPLIMIENTO.md).
- [Informe técnico SEMMA](docs/informe_tecnico_semma.md) y [diagramas editables](docs/VULNMINER.drawio).
- [Informe final de mejoras y lista de aceptación](docs/IMPROVEMENT_REPORT.md).
