# Dataset de VULNMINER

## Ampliación experimental de representatividad

El entrenamiento publicado tiene **375 fragmentos JavaScript de 515**, **43 Python** y **94 TypeScript**. Solo **19** tienen framework registrado y el mayor grupo reúne **353 registros**. API3, API4 y API7 tienen un grupo positivo de ajuste cada una. API5 y API10 carecen de positivos de ajuste con etiqueta revisada. API4 ofreció pares verificables en más proyectos y familias de procesamiento HTTP. Se seleccionó para el experimento.

| Conjunto | Filas | Positivos / negativos | Proyectos | Grupos | Python / TypeScript / JavaScript | Grupo mayor |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Histórico completo | 706 | 441 / 265 | 155 | 145 | 51 / 226 / 425 | 353 |
| A, desarrollo histórico | 612 | 394 / 218 | 123 | 114 | 51 / 142 / 415 | 353 |
| B, desarrollo complementario | 22 | 11 / 11 | 11 | 10 | 12 / 6 / 4 | 4 |
| C, desarrollo combinado | 634 | 405 / 229 | 134 | 124 | 63 / 148 / 419 | 353 |
| Reserva nueva | 6 | 3 / 3 | 3 | 3 | 4 / 2 / 0 | 2 |

Las filas históricas incluyen cuatro configuraciones YAML o Dockerfile. Las 28 filas nuevas proceden de 14 pares y 14 proyectos. El desarrollo incorporó Apollo Federation, Express body-parser, Django, FastAPI, MCP Python, MCP TypeScript, Express Multer, Starlette, Tornado, Vendure y Werkzeug. La reserva se fijó por proyecto antes del ajuste con aiohttp, GraphQL-core y tsParticles. Los dos SDK de MCP se mantuvieron juntos por linaje. Vendure aporta TypeScript con NestJS y Starlette y FastAPI aportan Python. Las familias abarcan límites de campos, ciclo de vida de cargas, sesiones HTTP, coste de extracción de parámetros, complejidad GraphQL, expresiones regulares y uso de memoria. [Fuentes, licencias y extractos fijados](../data/metadata/complementary_sources.json) · [Auditoría, recuentos y huellas](../data/metadata/complementary_corpus_audit.json).

El negativo de cada par acredita la corrección del aviso y de la unidad revisada. En la anotación de MCP TypeScript, el alcance incluye la configuración del nuevo límite. Se conservaron funciones completas y, en FastAPI y MCP Python, el código auxiliar donde se aplica el control. Los archivos de terceros y el corpus complementario permanecen en `data/local/representation/`, excluido de Git. El manifiesto guarda ruta, revisión, selector de unidad, licencia y SHA-256. Los CSV originales y el problema de concentración histórica quedan disponibles con sus huellas originales.

Para reconstruir la ampliación, descargue los archivos públicos del manifiesto desde `https://raw.githubusercontent.com/{project}/{revision}/{path}`. Use los nombres `cache` de cada revisión bajo `data/local/representation/sources/{id}/` y guarde la licencia del proyecto como `license.txt`. Al ejecutar `python -m training.build_complementary_dataset` se comprueban las huellas de las fuentes y el aislamiento de grupos, identificadores, firmas, pares, proyectos y avisos respecto de los corpus anteriores. El CSV completo y sus particiones se vuelven a comprobar por hash antes del ajuste.

## Corpus activo 2.0.1

La CLI activa y los cuadernos usan el corpus de `data/local/v2_0_1/`. Los CSV versionados en `data/processed/` contienen únicamente los 57 controles históricos. El corpus base de 522 filas se conserva en `data/local/`. Se verificó su reconstrucción en otro directorio y coincidieron las huellas del CSV completo y de las tres particiones históricas.

| Medida | 2.0.0 | 2.0.1 |
| --- | ---: | ---: |
| Registros | 522 | 706 |
| Positivos | 364 | 441 |
| Negativos de referencia | 158 | 265 |
| JavaScript | 458 | 425 |
| Python | 48 | 51 |
| TypeScript | 11 | 226 |
| YAML y Dockerfile | 5 | 4 |
| Repositorios externos | 72 | 155 |
| Etiquetas A05 | 305 | 281 |

La ampliación incorpora 230 cuerpos de funciones de pares previos y corregidos de [JsVul](https://doi.org/10.5281/zenodo.18195839) y 15 controles revisados de [FastAPI](https://github.com/fastapi/full-stack-fastapi-template/tree/a79cf1cd4c4b3884b24a9361844726736ae423fb) y [NestJS](https://github.com/nestjs/nest/tree/83d65dc57a82d81e640626e235bec280e2c791aa). Se retiraron las 61 filas de la prueba anterior. Los pares conservan el alcance del aviso y el negativo indica la versión corregida para ese aviso. Los controles tienen un alcance revisado por función, DTO o guard. El manifest conserva referencias, selectores, licencias declaradas y SHA-256 de los archivos. [Fuentes incrementales](../data/metadata/dataset_additions_v2_0_1.json).

JsVul conserva etiquetas de sus investigadores y el cotejo de casos API añade una revisión contextual de los avisos. Algunas correspondencias siguen siendo ambiguas, en especial entre autorización de objeto, de operación y de propiedades. Se registró la incertidumbre en la cobertura, sin contar como corroboración los casos disputados. Los extractos permanecen locales para respetar las licencias de cada repositorio de origen.

### Reconstruir el corpus activo

Descargue las tres fuentes del [manifest incremental](../data/metadata/dataset_additions_v2_0_1.json) en `data/local/sources/` con los nombres indicados. Si el corpus base ya coincide con las huellas de 2.0.0, ejecute directamente el segundo comando. Ambos imports verifican los archivos de origen.

```bash
python -m training.build_dataset --zenodo-dir data/local/sources
python -m training.revise_dataset
```

El corpus activo tiene SHA-256 `7a44ac2c7fa126d847d021aea2f27d48159245ff554c8c5f5fdbe408945948a7`. [Auditoría activa](../data/metadata/sample_extended_audit.json) · [Metadatos activos](../src/vulnminer/resources/model_metadata.json).

## Corpus base 2.0.0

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
