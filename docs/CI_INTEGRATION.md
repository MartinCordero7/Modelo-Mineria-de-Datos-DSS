# VULNMINER en integración continua

`vulnminer ci` verifica una revisión Git con el pipeline supervisado de preparación e inferencia de VULNMINER. Usa los modelos y umbrales 2.0.1 para ambos árboles y aplica la política a los resultados de OWASP Top 10:2025 y OWASP API Security Top 10:2023. La herramienta 2.1.0 conserva `vulnminer scan` para el escaneo local y los reportes existentes.

## Instalación y comandos

Se requiere una versión de Python admitida por el paquete y sus dependencias, Git en una ruta absoluta de `PATH` y un entorno virtual. La prueba del wheel empleó CPython 3.13.13 y scikit-learn 1.9.1. Instale un wheel fijo desde una ubicación confiable y verifique su SHA-256 antes de instalarlo en CI.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install /ruta/confiable/vulnminer-2.1.0-py3-none-any.whl
vulnminer version
vulnminer ci --help
```

En PowerShell, active el entorno mediante `.\.venv\Scripts\Activate.ps1`. Para construir el wheel desde el repositorio de VULNMINER, ejecute `python -m pip wheel --no-deps --wheel-dir dist .`. El wheel contiene el pipeline y los artefactos del modelo y declara las gramáticas de JavaScript y TypeScript como dependencias de instalación.

```bash
vulnminer ci /ruta/al/proyecto --base-sha "$BASE_SHA" --head-sha "$HEAD_SHA" \
  --policy /ruta/confiable/security-policy.yml --output /ruta/a/reportes
vulnminer scan /ruta/al/proyecto --standards owasp2025,api2023 --format json,html --output ./reportes
```

| Parámetro de `ci` | Contrato |
| --- | --- |
| `PATH` | Raíz de un repositorio Git con árbol de trabajo. Por defecto, `.`. |
| `--base-sha`, `--head-sha` | Obligatorios. Hashes completos de commits locales. |
| `--policy` | Obligatorio. YAML confiable con el esquema completo. Las rutas relativas se resuelven desde el directorio de invocación. |
| `--output`, `-o` | Directorio de destino para `analisis-ci.json`. Por defecto, `./reports`. |
| `--mode` | `incremental` por defecto. `full` analiza todos los componentes del árbol. Para evaluar un único commit con cobertura completa, use el mismo hash en ambos parámetros. |
| `--repo`, `--pr-number`, `--source-branch`, `--target-branch`, `--actor`, `--run-id` | Metadatos opcionales. `--pr-number` recibe un entero positivo. |

## Git, alcance y comparación

- El diff compara `merge-base(BASE_SHA, HEAD_SHA)` con `HEAD_SHA`, equivalente a la comparación de tres puntos de Git cuando existe un ancestro común único. El reporte distingue el SHA base solicitado del ancestro usado para comparar hallazgos. Se exige historial completo y se rechazan commits ausentes y ancestros ambiguos. [Documentación de git diff](https://git-scm.com/docs/git-diff).
- Se registran adiciones, modificaciones, eliminaciones, renombramientos detectados por Git y cambios de tipo. Las rutas distinguen código, configuración, dependencias y otros archivos. Los renombramientos usan la heurística de similitud de Git y pueden aparecer como eliminación más adición. Enlaces y submódulos se excluyen. Los blobs binarios se identifican por bytes nulos cuando se leen. Un archivo de un formato soportado que resulte binario, supere 1 MiB o quede omitido dentro del alcance requerido produce un error. Se conservan las exclusiones fijas del descubrimiento para directorios de dependencias instaladas, compilación y similares. Un archivo soportado modificado directamente que cae bajo esas exclusiones también produce un error.
- Los analizadores consumen blobs del árbol indicado. El checkout actual puede estar en otro commit y tener archivos modificados o sin seguimiento. El análisis de esos blobs mantiene las funciones, decoradores, rutas y bloques completos que reconoce el analizador. Las posiciones que aparecen en los hallazgos corresponden al árbol analizado.
- Un cambio de código ordinario se amplía al microservicio afectado. Configuraciones, dependencias, eliminaciones, renombramientos, cambios de tipo y rutas con nombres asociados a autenticación, middleware, guards o código compartido amplían el análisis al proyecto. También se amplía cuando la propiedad del archivo es incierta. Un diff vacío o un cambio exclusivamente de documentación Markdown, reStructuredText o AsciiDoc puede terminar sin unidades para inferencia.
- Los hallazgos de los dos árboles se comparan por ruta y renombramiento, unidad, evidencia normalizada y clasificación. La huella incluye el servicio, la ruta, la identidad inferida de la unidad y el resultado de clasificación. Puede repetirse entre unidades similares y cambiar al renombrar un archivo. El `id` del hallazgo identifica su ubicación dentro del reporte. El comparador puede distinguir `new`, `preexisting`, `modified` y `unknown`. Los `resolved` aparecen en la sección histórica. Un cambio de ubicación por sí solo puede conservar `preexisting`. Si hay ambigüedad o falta una parte del análisis requerido para comparar, se registra `unknown`.

## Política

El YAML seguro admite únicamente las claves de la versión 1 del esquema. El ejemplo se encuentra en la raíz del repositorio de VULNMINER. [security-policy.yml](../security-policy.yml).

```yaml
version: 1
blocking_severities: [critical, high]
pending_review: by_severity
uncategorized: block
analysis_errors: error
unsupported_files: warn
incomplete_analysis: error
preexisting_blocking_severities: []
```

| Clave | Efecto |
| --- | --- |
| `blocking_severities` | Lista de severidades que bloquean. Admite `critical`, `high`, `medium`, `low` e `informational`. |
| `pending_review` | `by_severity` aplica el criterio de severidad. `block` añade bloqueo a todo hallazgo pendiente de revisión. |
| `uncategorized` | `block` añade bloqueo si el clasificador binario emitió un hallazgo sin categoría. `warn` lo registra sujeto a los demás criterios. |
| `analysis_errors`, `incomplete_analysis` | `error` o `warn` para errores de archivos y cobertura incompleta del análisis histórico. Cualquier fallo de un archivo requerido del árbol HEAD devuelve 2. |
| `unsupported_files` | `warn` registra formatos fuera del alcance. `error` devuelve 2 ante archivos no soportados en el alcance actual o cambios que afectan dichos archivos en el árbol histórico. |
| `preexisting_blocking_severities` | Añade severidades bloqueantes para hallazgos comprobados como preexistentes. Todo hallazgo sujeto a un bloqueo general conserva esa decisión. |

La política predeterminada de ejemplo prioriza los impactos estimados alto y crítico y exige revisión para las alertas sin categoría. Son criterios técnicos ajustables del laboratorio. La confianza es la salida del modelo, la severidad es una estimación separada y el bloqueo es una decisión de política. La política aporta condiciones de integración sin alterar las predicciones ni crear categorías.

## Evidencia JSON y códigos de salida

El esquema CI `1.0` se escribe en `analisis-ci.json` mediante reemplazo atómico.

| Sección | Contenido |
| --- | --- |
| `metadata` | Versiones de la herramienta y del modelo, hashes de los artefactos y del dataset, commits base y HEAD, ancestro de comparación, fecha UTC, duración, estándares, modalidad y política con su SHA-256. Incluye los metadatos del PR que se hayan suministrado. |
| `scope`, `files` | Motivo del alcance, componentes identificados y analizados, diff, rutas analizadas directamente o por contexto, exclusiones, formatos no soportados y eliminaciones. |
| `summary`, `findings` | Conteos y hallazgos del árbol HEAD con ubicación, OWASP, CWE, confianza, severidad y justificación, recomendación, verificación, huella, relación con el cambio, procedencia y motivos de bloqueo. La evidencia CI es un resumen técnico con el campo `code_snippet` vacío. |
| `comparison` | Estado de la comparación, cobertura y errores históricos, hallazgos resueltos y hallazgos históricos con procedencia ambigua. |
| `result` | Estado, código de salida, decisión del control, motivos, errores, advertencias, limitaciones y categorías sin evaluación. |

| Código de `ci` | Estado | Significado |
| --- | --- | --- |
| 0 | `passed` | Análisis y escritura completados. La política de VULNMINER se satisface. |
| 1 | `blocked` | Análisis y escritura completados. La política registra hallazgos bloqueantes. |
| 2 | `error` | El análisis o la escritura falló. Tiene prioridad sobre cualquier hallazgo. |

`scan` usa el contrato previo de 0 al completar la generación de reportes, 1 ante un fallo de escaneo y 2 para errores de sintaxis de la CLI. Su código 0 es independiente del número de hallazgos. En `ci`, los errores de ejecución intentan producir JSON estructurado y los errores de escritura se comunican por stderr. La sintaxis inválida se resuelve antes del análisis. Reserve un directorio por ejecución y compruebe el SHA y el estado del JSON antes de archivar el artefacto.

## Preparación para GitHub Actions

- Obtenga el historial completo con `fetch-depth: 0`. Suministre `github.event.pull_request.base.sha` y `github.event.pull_request.head.sha` para análisis de un PR. Si hace checkout explícito de la rama fuente, use su SHA. Para evaluar el resultado de una integración, indique explícitamente el hash del commit de integración y use `--mode full`. Ambos commits y sus objetos deben existir en el repositorio local. [Configuración de checkout](https://github.com/actions/checkout#scenarios).
- Instale el wheel confiable en un entorno controlado, fuera del checkout evaluado. Proteja la política y el destino de los reportes en ubicaciones controladas por el job. Invoque el ejecutable instalado desde un directorio confiable con `PATH` y el entorno de Python controlados. Pase los metadatos del evento como argumentos y mantenga el mínimo de permisos del token. [Uso seguro de GitHub Actions](https://docs.github.com/en/actions/reference/security/secure-use).
- Conserve el código de salida de VULNMINER para el control e incluya la subida del artefacto en una etapa que se ejecute también tras fallos. La decisión de VULNMINER es una entrada a las verificaciones de integración.

## Ejecución local verificada

Se instaló el wheel en un entorno virtual limpio de Windows y se invocó el ejecutable sobre un repositorio temporal independiente. Para reproducir la secuencia, cree un commit con `README.md`, otro con un cambio exclusivamente en ese documento, un tercero que incorpore el proyecto de prueba y un `local_config.yml` con `token: "ci-fixture-secret-value"`, y un cuarto que reemplace esa línea por `this is broken: [`. Use como `BASE_SHA` y `HEAD_SHA` los commits consecutivos de cada escenario, y aplique el YAML de ejemplo desde fuera del proyecto. [Proyecto de prueba](../tests/fixtures/proyecto-microservicios).

```bash
vulnminer ci . --base-sha "$BASE_SHA" --head-sha "$HEAD_SHA" \
  --policy "$VULNMINER_ROOT/security-policy.yml" --output "$REPORT_DIR" \
  --repo espe/demo-ci --pr-number 1
```

| Cambio | Código del proceso | Resultado obtenido |
| --- | --- | --- |
| Solo `README.md` | 0 | 0 archivos analizados, 0 hallazgos y 1 formato fuera del alcance registrado como advertencia. |
| Adición del proyecto de prueba y YAML válido | 1 | 12 archivos analizados en cuatro microservicios. El modelo emitió 26 hallazgos y la política bloqueó dos sin categoría. |
| YAML inválido confirmado en HEAD | 2 | 11 archivos analizados, 1 error de configuración y 25 hallazgos parciales. El error tuvo prioridad. |

El comando `scan` del wheel devolvió 0 sobre el mismo árbol válido y escribió JSON y HTML con 26 hallazgos. En la prueba con cambios, el modelo emitió `API1:2023`, `API2:2023` y `API8:2023`. Los ejemplos anotados como `API3:2023` y `API7:2023` en ese proyecto quedaron sin esas etiquetas. Este resultado describe la demostración con ese proyecto.

## Alcance de la evidencia

La ampliación contextual es heurística y carece de un grafo de dependencias entre archivos. Las unidades y señales disponibles dependen de los analizadores existentes. La evaluación usa análisis estático y predicciones supervisadas, con posibles falsos positivos y negativos. Un hallazgo resuelto significa que dejó de aparecer en la comparación. Los manifiestos se inspeccionan estáticamente y el control carece de inventario de CVE de dependencias. En CI se omiten fragmentos y se redactan patrones conocidos de credenciales en los campos textuales. Evite incluir credenciales en nombres de archivos, ramas o metadatos suministrados al control.
