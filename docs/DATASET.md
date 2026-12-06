# Dataset de VULNMINER

La versión 2.0 combina **57 controles locales** con **465 extractos retenidos de pares públicos de corrección**. El corpus reúne 364 positivos y 158 negativos. En el componente externo, un negativo indica la variante corregida para el aviso de referencia. Su etiqueta tiene el alcance del caso documentado.

| Origen | Lenguaje o formato | Positivos | Negativos |
| --- | --- | ---: | ---: |
| Controles VULNMINER | Python | 16 | 11 |
| Controles VULNMINER | JavaScript | 9 | 5 |
| Controles VULNMINER | TypeScript | 3 | 8 |
| Controles VULNMINER | YAML | 2 | 1 |
| Controles VULNMINER | Dockerfile | 1 | 1 |
| Zenodo 13870382 | Python | 12 | 9 |
| Zenodo 13870382 | JavaScript | 321 | 123 |
| Total | | **364** | **158** |

## Fuentes incorporadas

- `VULNMINER-CONTROLADO` procede del generador versionado. Cada fila referencia su ID. Los nombres que el generador originalmente asignaba a NIST, OWASP, GitHub o ESPE se conservan en `historical_source` como etiquetas históricas. La auditoría del generador confirmó que esos rótulos se aplicaban a plantillas locales.
- `ZENODO-13870382` corresponde a la compilación MIT v2.0 de Yuejun Guo y Zanis Ali Khan, con contribución de Fran Casino. La muestra final conserva referencias a 72 repositorios de origen y 81 avisos CVE. Se excluyen nombres de pruebas, fixtures, demostraciones de ataque y archivos generados mediante patrones de ruta. Se exige CWE con correspondencia web, repositorio y CVE, sintaxis válida en ambas versiones y diferencia estructural. La muestra se limita a 60 pares por repositorio y a fragmentos de 40 a 3.000 caracteres. [Registro, archivos y licencia de la compilación](https://doi.org/10.5281/zenodo.13870382).

OWASP Benchmark Python, SARD y PyCode-Vul se revisaron como posibles fuentes. El corpus final no contiene registros de ellos. La muestra de PyCode-Vul inspeccionada no presentaba CWE de referencia en los registros con CVE examinados. Las etiquetas API de los pares Zenodo se dejan vacías porque ese origen aporta CWE sin una validación adicional del contexto de API. [OWASP Benchmark Python](https://github.com/OWASP-Benchmark/BenchmarkPython) · [SARD](https://samate.nist.gov/SARD/) · [PyCode-Vul](https://huggingface.co/datasets/S-AIR-L/PyCode-Vul).

## Regeneración y alcance de la licencia

Descargue los archivos del registro Zenodo y guárdelos con sus nombres originales en `data/local/sources/`. El importador verifica SHA-256 antes de leerlos. Los extractos se mantienen en un directorio local excluido de Git. La licencia MIT indicada por Zenodo corresponde a la compilación. La redistribución de los fragmentos de origen requiere revisar sus licencias y atribuciones originales. El wheel contiene el modelo y el catálogo, y los metadatos públicos del experimento referencian los datos sin incluir su código.

| Archivo | SHA-256 |
| --- | --- |
| `data_Python.csv` | `58d69d6d4449c47d7805cb1c893f48de03c0e425e76ba7d615ed3734b6ad520f` |
| `data_JavaScript.csv` | `bd59de315ff9128e7bddd885a982ecb1a993292f28dac25d72fdbf52206db693` |

[Descargar CSV de Python](https://zenodo.org/records/13870382/files/data_Python.csv?download=1) · [Descargar CSV de JavaScript](https://zenodo.org/records/13870382/files/data_JavaScript.csv?download=1).

```bash
python -m training.build_dataset --zenodo-dir data/local/sources
```

El comando produce `data/local/dataset_vulnminer.csv`, `train.csv`, `val.csv`, `test.csv` y `sample_audit.json`. Se distribuye una [copia de la auditoría sin código](../data/metadata/sample_extended_audit.json). El [diccionario de datos](../data/metadata/data_dictionary.json) indica tipos, ausencias y finalidad de los campos. El [registro de fuentes](../data/metadata/sources_registry.json) documenta procedencia y alcance.

## Etiquetado y representatividad

Las columnas `owasp_web` y `owasp_api` admiten varios IDs separados por `|`. CWE, etiquetas OWASP, origen, aviso, rutas y grupos nunca ingresan a las características del modelo. Se eliminó CWE-16 como identificador de debilidad concreta porque representa un grupo de configuración. La matriz de cobertura diferencia catálogo, corpus y prueba. [Correspondencias CWE y OWASP](OWASP_COVERAGE.md).

JavaScript e Inyección dominan después de ampliar el corpus. NestJS y las configuraciones proceden de controles pequeños. Se conservan estos estratos para medir el alcance y se registran por separado sus limitaciones. La fase Explore describe cantidades, señales, longitudes, campos no aplicables y desbalance. [Cuaderno Explore](../notebooks/02_explore.ipynb).
