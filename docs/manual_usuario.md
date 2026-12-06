# Manual de uso y guía de demostración

## Preparar la instalación

Desde el repositorio, cree un entorno con CPython 3.13 y ejecute `python -m pip install .`. Para verificar la instalación empaquetada, construya el wheel y ubíquelo en el entorno de la demostración.

```bash
python -m pip wheel --no-deps --wheel-dir dist .
python -m pip install dist/vulnminer-2.0.0-py3-none-any.whl
vulnminer version
```

La instalación incluye el catálogo OWASP y los artefactos de inferencia. El directorio del proyecto analizado puede ser externo al repositorio.

## Secuencia para la demostración

1. Muestre la versión instalada y el [dataset](DATASET.md). Cite 522 filas, 158 negativos y la huella del corpus.
2. Presente los cinco [cuadernos SEMMA](../notebooks/) en orden. En Sample, muestre la tabla de intersecciones. En Explore, explique el predominio de JavaScript e Inyección. En Modify, verifique la matriz y la correspondencia con el pipeline serializado.
3. Compare los tres algoritmos en Model. Justifique Random Forest binario y Linear SVM multietiqueta con las tablas de validación.
4. En Assess, muestre la matriz de confusión, los soportes por categoría y los falsos positivos. [Evaluación](MODEL_EVALUATION.md).
5. Abra una terminal en la raíz del proyecto que se evaluará. Si se usa el proyecto del docente, conserve el wheel y los umbrales ya preparados.
6. Ejecute la instrucción de escaneo.

   ```bash
   vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes
   ```

7. Identifique servicios, tecnologías, archivos procesados, omisiones y lenguajes sin análisis en la salida.
8. Abra `reportes/analisis.json` y muestre el identificador, la ubicación, los puntajes y las listas completas de categorías.
9. Abra `reportes/analisis.html` y filtre por servicio, categoría, severidad y estado. Examine evidencia, recomendación y justificación de impacto.
10. Explique el alcance de los resultados. Una puntuación alta indica que el modelo detectó un patrón. La verificación depende del contexto del servicio y de la revisión técnica. [Cobertura](OWASP_COVERAGE.md) · [Validación externa](EXTERNAL_VALIDATION.md).

## Opciones

| Opción | Uso |
| --- | --- |
| `--standards` | `owasp2025`, `api2023` o ambos separados por comas |
| `--format` | `json`, `html` o ambos separados por comas |
| `--output` | Ruta de salida, relativa a la terminal o absoluta |
| `--exclude` | Nombres adicionales de directorios, separados por comas |

Si el análisis devuelve errores parciales, consulte las rutas y causas en la sección de alcance de los reportes. Los códigos de salida indican un error de invocación o de procesamiento global. Los reportes existentes con el mismo nombre se reemplazan al finalizar cada escritura.

## Regenerar los cuadernos de modelado y evaluación

Con el corpus y los modelos disponibles, el siguiente comando ejecuta y guarda Modify, Model y Assess. Si falla la generación de alguno, se conservan los cuadernos anteriores.

```bash
python -m training.create_notebooks_3_4_5
```

Use `--no-execute` si necesita guardar únicamente las plantillas sin salidas.
