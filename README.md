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

En Linux o macOS, active el entorno con `source .venv/bin/activate`. Para distribuir la herramienta, genere el wheel con `python -m pip wheel --no-deps --wheel-dir dist .` e instálelo con `python -m pip install dist/vulnminer-2.1.0-py3-none-any.whl`. [Manual y demostración](docs/manual_usuario.md).

## Integración continua

```bash
vulnminer ci . --base-sha "$BASE_SHA" --head-sha "$HEAD_SHA" \
  --policy /ruta/confiable/security-policy.yml --output ./reportes
```

`ci` lee el árbol Git de `HEAD_SHA`, compara sus archivos con el ancestro común de ambos commits y analiza los servicios afectados o el proyecto completo con `--mode full`. Escribe `analisis-ci.json` y devuelve **0** si satisface la política, **1** si hay hallazgos bloqueantes o **2** si existe un fallo de ejecución. `scan` conserva su comportamiento y sus formatos JSON y HTML. [Contrato de CI y ejemplos](docs/CI_INTEGRATION.md) · [Política de ejemplo](security-policy.yml).

## Resultados

El corpus ampliado contiene **706 registros**, con **265 negativos de referencia**. En la nueva prueba reservada de 94 fragmentos, los falsos positivos bajaron de **47 a 6** respecto al modelo 2.0.0 aplicado al mismo conjunto. El candidato detectó **3 de 47 positivos**, con exactitud balanceada **0,468**. El menor volumen de alertas no se tradujo en mejor discriminación general. [Dataset](docs/DATASET.md) · [Evaluación](docs/MODEL_EVALUATION.md).

La demostración en un proyecto de cuatro servicios corroboró cinco categorías web y dos API en sus casos anotados. La prueba de integración de TypeScript respalda A05 por separado. El catálogo conserva las veinte categorías y la matriz indica cuáles se evaluaron. [Cobertura](docs/OWASP_COVERAGE.md) · [Validación externa](docs/EXTERNAL_VALIDATION.md).

El diagnóstico 2.0.2 comparó representaciones, contraste de pares y clasificación con etiquetas API de alcance revisado. El candidato quedó experimental tras la evaluación con grupos nuevos. El paquete sigue usando los modelos 2.0.1. [Diagnóstico y reproducción del experimento](docs/MODEL_EVALUATION.md#diagnóstico-y-candidato-experimental-202).

## Reproducción

Desde el repositorio, instale `python -m pip install -e ".[dev]"`. Las fuentes con hashes se descargan a `data/local/sources/`. El primer comando solo hace falta si falta el corpus 2.0.0. La CLI carga los modelos activos desde `src/vulnminer/resources/` y los cuadernos leen el dataset declarado en el manifiesto. El corpus de terceros queda en el directorio local. [Fuentes y reconstrucción](docs/DATASET.md).

```bash
python -m training.build_dataset --zenodo-dir data/local/sources
python -m training.revise_dataset
python -m training.train_models --data-dir data/local/v2_0_1
python -m training.create_notebooks --execute
python -m pytest --cov=vulnminer --cov-report=term
```

Los cinco cuadernos ejecutados se conservan en [notebooks](notebooks/). Las huellas enlazan el corpus, las particiones y los artefactos que utiliza la CLI. El corpus controlado versionado en `data/processed/` contiene 57 casos y se puede reconstruir sin descargas mediante `python -m training.build_dataset`. [Análisis de independencia](docs/DATA_LEAKAGE_ANALYSIS.md).

## Documentación del laboratorio

- [Auditoría inicial](docs/AUDITORIA_INICIAL.md) y [matriz RF01–RF10](docs/MATRIZ_CUMPLIMIENTO.md).
- [Informe técnico SEMMA](docs/informe_tecnico_semma.md) y [diagramas editables](docs/VULNMINER.drawio).
- [Informe final de mejoras y lista de aceptación](docs/IMPROVEMENT_REPORT.md).
