# Correcciones para el Informe Técnico (PDF)

Este archivo registra correcciones de la versión histórica. Para el informe y las métricas vigentes, consulte [el informe técnico SEMMA](informe_tecnico_semma.md) y [la evaluación actual](MODEL_EVALUATION.md).

Texto listo para reemplazar en `Informe_Tecnico_VULNMINER.pdf`. Las cifras provienen de `models/model_metadata.json`, de `data/processed/*.csv` y de la ejecución de `training/train_models.py`.

---

## 2.1.1 Población y fuentes (añadir al final)

> Los registros fueron **generados de forma controlada** por el equipo mediante `training/build_dataset.py`, a partir de plantillas que reproducen patrones documentados en NIST SARD, OWASP Benchmark, NodeGoat/Juice Shop y advisories públicos de GitHub. La columna `source` identifica la fuente de la que se tomó el patrón, no una copia literal del caso original. Esta decisión permitió controlar el etiquetado y el balance, a costa de una menor diversidad sintáctica (ver Sección 3).

## Tabla 2. Particiones del conjunto de datos (reemplazar)

| Partición | Registros | Proporción |
|---|---:|---:|
| Entrenamiento | 287 | 46.3 % |
| Validación | 172 | 27.7 % |
| Prueba | 161 | 26.0 % |

> La partición por `project_id` con `GroupShuffleSplit` garantiza que ningún proyecto aparezca en dos particiones; como los grupos tienen tamaños distintos, no se alcanza exactamente el 70/15/15 recomendado.

## Tabla 3. Comparativa en validación (reemplazar)

| Tarea | Algoritmo | Accuracy / Hamming | Precision | Recall | F1 / Macro-F1 |
|---|---|---:|---:|---:|---:|
| Binaria | Regresión Logística (L2, balanced) * | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| Binaria | Random Forest (150 árboles, balanced) | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| Binaria | SVM lineal calibrado | 0.7326 | 0.6849 | 1.0000 | 0.8130 |
| Multietiqueta | Regresión Logística (MultiOutput) | 0.0036 | — | — | 0.9698 |
| Multietiqueta | Random Forest (MultiOutput) * | 0.0000 | — | — | 1.0000 |
| Multietiqueta | SVM lineal (MultiOutput) | 0.0018 | — | — | 0.9808 |

**Justificación de la selección (reemplazar):** el criterio de selección fue el F1 en validación para la tarea binaria y el Macro-F1 para la multietiqueta. En la tarea binaria, Regresión Logística y Random Forest empataron (F1 = 1.0), y se eligió Regresión Logística por ser más simple e interpretable (coeficientes por característica) y por entregar probabilidades mejor calibradas. En la tarea multietiqueta, Random Forest obtuvo el mayor Macro-F1 (1.0). SVM lineal quedó por debajo en la tarea binaria (F1 = 0.81) por su baja precisión.

## Tabla 4. Métricas en el conjunto de prueba (reemplazar)

| Tarea | Métrica | Valor |
|---|---|---:|
| Binaria (LR) | Accuracy / Precision / Recall / F1 / ROC-AUC | 1.00 |
| Multietiqueta (RF) | Hamming Loss | 0.00 |
| Multietiqueta (RF) | Micro-F1 / Macro-F1 | 1.00 |

Tabla 5: todas las categorías con P = R = F1 = 1.00. Soportes: A01 24, A02 6, A04 6, A05 26, A07 12, A08 6, A10 6, API1 6, API2 12, API3 6, API5 6, API7 6, API8 12.

## 3. Análisis y discusión de resultados (reemplazar 3.1 a 3.3)

**3.1 Sobreajuste y fuga por similitud.** Las métricas perfectas en validación y prueba no reflejan la capacidad real de generalización. Al generar el corpus con plantillas, existen 166 fragmentos duplicados exactos y 135 de los 161 registros de prueba tienen un fragmento casi idéntico (que difiere solo en números o identificadores) en entrenamiento. La partición por proyecto evita compartir proyectos, pero no plantillas. Esta es la principal limitación metodológica del trabajo.

**3.2 Evaluación sobre proyectos no utilizados en el entrenamiento.**

- *Proyecto de prueba `tests/fixtures/proyecto-microservicios`* (4 servicios en FastAPI y Express, con Dockerfile, `application.yml` y docker-compose; escrito a mano y no usado en el entrenamiento): 9 hallazgos. 8 se clasifican y cubren **A02, A04, A05, A07 y A10** de OWASP Top 10:2025, y **API1, API2, API7 y API8** de OWASP API Security Top 10:2023. 1 hallazgo (`pickle.loads`) queda como *Pendiente de revisión*.
- *Falsos negativos observados:* el BOLA de `users.controller.js` (línea 9) no se reporta, porque su mayor probabilidad por categoría fue 0.41 y no superó el umbral de 0.5. Tampoco se detecta el secreto JWT definido a nivel de módulo, porque el analizador de JavaScript solo extrae funciones o handlers.
- *Proyecto real NestJS/TypeScript (`ms-users-nestjs`, 46 archivos):* 26 fragmentos se marcan como sospechosos. Solo 2 reciben categoría (A05); los 24 restantes quedan como *Pendiente de revisión*, entre ellos decoradores y guards que en realidad son seguros. Esto muestra un alto número de falsos positivos del Nivel 1 en código real y una brecha de dominio entre las plantillas de entrenamiento y los frameworks modernos.

**3.3 Decisiones para controlar errores.** El modelo no asigna categoría ni CWE de forma arbitraria. Si ninguna etiqueta del Nivel 2 alcanza p ≥ 0.30, el hallazgo se reporta con severidad *Por determinar* y estado *Pendiente de revisión*. Cuando un analizador de configuración aporta una CWE explícita, se usa la tabla documentada de correspondencias CWE–OWASP (`mappings/`). La confianza reportada siempre es la probabilidad emitida por el modelo, y la severidad se calcula por separado a partir de la categoría y la CWE.

## Tabla 6. Categorías no evaluadas (reemplazar)

| Categoría | Motivo |
|---|---|
| A03:2025 Supply Chain | Requiere SCA contra bases OSV/NVD |
| A06:2025 Insecure Design | Requiere modelado de amenazas; sin ejemplos etiquetados |
| A09:2025 Logging & Alerting | Requiere evaluar la infraestructura de monitoreo; sin ejemplos |
| API4:2023 Resource Consumption | Requiere pruebas de carga en ejecución |
| API6:2023 Business Flows | Requiere contexto de la lógica de negocio |
| API9:2023 Inventory | Requiere un inventario de endpoints en ejecución |
| API10:2023 Unsafe Consumption | Requiere conocer las APIs de terceros consumidas; sin ejemplos |

*Entrenadas pero sin evidencia en la demostración:* A01, A08, API3 y API5.

## 6. Conclusiones (reemplazar 2 y 5)

2. La arquitectura jerárquica (Regresión Logística binaria y Random Forest multietiqueta) clasifica correctamente los patrones del corpus. Sin embargo, las métricas perfectas se explican en gran medida por la similitud entre plantillas. En proyectos reales, la herramienta funciona mejor como un **priorizador de revisión** que como un clasificador definitivo.

5. La herramienta cumple el flujo exigido: descubre microservicios, analiza Python y JavaScript/TypeScript junto con sus configuraciones, clasifica según OWASP 2025 y API 2023, y genera reportes JSON y HTML con evidencia, CWE, severidad y recomendación. Las mejoras prioritarias son:
   - deduplicar por similitud antes de partir el dataset;
   - incorporar código real etiquetado (OWASP Benchmark original, CVEfixes);
   - ajustar hiperparámetros con validación cruzada agrupada (`GroupKFold`);
   - añadir soporte para Java.

**Eliminar:** el párrafo de la sección 3.3 original ("se infiere que… especificidad ~50 %") y la afirmación "cumple la totalidad de los 28 criterios".
