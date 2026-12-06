# Validación sobre proyectos externos

## Reserva del corpus complementario

Se fijaron tres pares de aiohttp, GraphQL-core y tsParticles antes del ajuste. Los seis fragmentos corresponden a revisiones verificadas. La auditoría registra cero cruces por proyecto, aviso, par, ID, firma exacta, firma estructural y grupo con los corpus históricos y el nuevo desarrollo. Los tres proyectos se analizaron como código fuente estático. La reserva conserva seis unidades extraídas y cero hallazgos API4 integrados. [Aislamiento verificable](../data/metadata/complementary_corpus_audit.json) · [Resultados por unidad](../data/metadata/complementary_assessment.json).

## Reserva de la cuarta categoría API

Postiz se analizó en dos raíces separadas con las revisiones indicadas en el manifiesto. El aviso de mantenimiento respalda la etiqueta API7 en la versión anterior y el alcance del negativo se limita a la corrección. Los controles registraron cero coincidencias de ID, hash exacto y estructural, grupo, par, proyecto o aviso con los corpus previos y el ajuste API7. Se ejecutó en ambas raíces el comando `vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes`. Cada escaneo generó JSON y HTML y analizó un archivo. La unidad relevante comienza en la línea 15 en ambos casos. [Referencia y versiones](../data/metadata/fourth_api_sources.json) · [Auditoría de aislamiento y escaneo](../data/metadata/fourth_api_assessment.json).

Se corroboró la extracción del contexto del middleware. Tanto con el modelo activo como con el candidato se omitió la versión afectada y la versión corregida quedó sin etiqueta API7. No se emitió un hallazgo API7 con ubicación y recomendación en esta reserva. La limitación observada corresponde al puntaje binario y a las dos salidas de categoría. El tamaño de un solo par permite verificar esta regresión del sistema completo. Los resultados carecen de alcance para estimar el rendimiento general de API7.

## Seguimiento de API2 y API3

La nueva reserva contiene ocho fragmentos en cuatro pares de proyectos distintos, tres de autenticación y uno de autorización por propiedad. Las versiones corregidas tienen alcance limitado al aviso. Los controles excluyen coincidencias por ID, hash exacto o estructural, grupo, par, repositorio y alias con los corpus anteriores y con las reservas 2.0.2 de cuatro y 154 fragmentos. Los fragmentos quedaron separados del ajuste. Su aislamiento por función dejó el contexto HTTP sin acreditar y las estrategias integradas omitieron ambas categorías. [Definición rastreable](../data/metadata/focused_api_reserve.json) · [Auditoría y resultados](../data/metadata/focused_api_assessment.json).

La regresión sobre el proyecto anotado recuperó API2 en la ubicación esperada y mantuvo 25 hallazgos. Desde la raíz del proyecto NestJS se generaron ambos formatos y se reprodujeron 61 candidatos en 37 archivos. [Comparación por estrategia](MODEL_EVALUATION.md#inferencia-con-api2-y-api3).

## Regresión con el candidato 2.0.2

Se repitió la inferencia con los analizadores reales en los 14 casos anotados ya observados. El modelo activo reprodujo 8 VP, 3 VN, 0 FP y 3 FN. El candidato produjo 6 VP, 3 VN, 0 FP y 5 FN. Conservó las cinco categorías web corroboradas en esos casos y emitió API8. El modelo activo también conserva API1. Esta comprobación es una regresión funcional. La medición independiente usa pares de proyectos diferentes de JsVul y se documenta aparte. [Regresión por ubicación](../data/metadata/model_assessment_v2_0_2.json) · [Prueba independiente](MODEL_EVALUATION.md#validación-y-evaluación-independiente).

## Repetición con el wheel 2.0.1

Se volvió a instalar el wheel en un entorno virtual y se ejecutó la instrucción de la CLI desde las dos raíces externas, con los reportes en `reports/laboratorio-v2.0.1/`. Se usaron los mismos proyectos y anotaciones para esta comparación. La prueba nueva de JsVul es independiente de las dos revisiones de la CLI. [Prueba reservada y comparación](MODEL_EVALUATION.md).

| Proyecto | Archivos 2.0.0 / 2.0.1 | Hallazgos 2.0.0 / 2.0.1 | Categorizados 2.0.0 / 2.0.1 | Pendientes 2.0.0 / 2.0.1 |
| --- | ---: | ---: | ---: | ---: |
| proyecto-microservicios | 11 / 11 | 34 / 25 | 28 / 23 | 33 / 23 |
| productos-categorias-espam | 37 / 37 | 135 / 61 | 74 / 43 | 135 / 61 |

En el proyecto NestJS, la revisión inicial encontró cero duplicados exactos y dos solapamientos de ubicación. Ambos correspondían a callbacks del mismo decorador ORM. El analizador agrupa cada propiedad decorada en una unidad y reconoce el contexto API de guards o estrategias de autenticación identificados por AST. La reducción de candidatos también refleja el nuevo clasificador y el umbral. No hay verdad de referencia exhaustiva para NestJS. [Resumen NestJS 2.0.1](../data/metadata/nestjs_validation_v2_0_1.json).

En los 14 casos anotados del proyecto de demostración, **2.0.1 produjo 8 VP, 3 VN, 0 FP y 3 FN**, frente a 9 VP, 2 VN, 1 FP y 2 FN. La precisión fue 1,000, el recall 0,727 y el F1 0,842. Se corroboraron **A02, A04, A07, A08 y A10**, y **API1 y API8**. A05 sigue representada en una prueba de integración TypeScript con el modelo real. A01 se acertó en un fragmento de la prueba reservada, pero no se corroboró en los casos anotados del escaneo actual. [Evidencia por ubicación 2.0.1](../data/metadata/demo_validation_v2_0_1.json) · [Matriz OWASP](OWASP_COVERAGE.md).

## Validación histórica 2.0.0

Se instaló el wheel `vulnminer-2.0.0-py3-none-any.whl` en un entorno virtual independiente con CPython 3.13.13. El comando se ejecutó desde la raíz de cada proyecto.

```bash
vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes
```

El escaneo se realizó sin ejecutar código ni ensayar peticiones contra los proyectos. Los pesos y umbrales se conservaron durante la validación.

| Proyecto | Origen | Servicios | Archivos | Hallazgos | Categorizados | Pendientes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| proyecto-microservicios | Fixture existente con FastAPI, Express, Maven y Docker Compose | 4 | 11 | 34 | 28 | 33 |
| productos-categorias-espam | Proyecto hermano NestJS, revisión `eecf5211b4aaa2f703886a8c9e65f9da9b28628b` | 1 | 37 | 135 | 74 | 135 |

En la fixture se inventariaron `api-gateway`, `order-service`, `product-service` y `user-service`, más Compose en la raíz. Java aparece detectado sin análisis de su código. NestJS se reconoció por su manifiesto y la gramática TypeScript analizó sus archivos. Sin verdad de referencia completa en el proyecto NestJS, los 135 hallazgos se presentan como candidatos pendientes. La primera ejecución registró 353 avisos, 272 procedentes del lockfile. Su tratamiento se corrigió para conservar la validación del manifiesto sin clasificar versiones o metadatos como código de aplicación.

El proyecto de demostración se evaluó en **14 casos delimitados por archivo y líneas**. Se observaron **9 VP, 2 VN, 1 FP y 2 FN**, con precisión **0,900**, recall **0,818** y F1 **0,857** dentro del subconjunto anotado. Un caso con consulta parametrizada recibió un hallazgo binario sin categoría. El sistema omitió dos casos en el servicio Python, en autorización de objeto y asignación de propiedades. La consulta dinámica de Express fue marcada como problemática con categorías diferentes de la referencia. Estas métricas describen los casos anotados, sin evaluar todos los candidatos del escaneo. [Casos de referencia](../tests/fixtures/expected_lab_cases.json) · [Resultados por ubicación](../data/metadata/demo_validation.json).

Se corroboraron **A01, A04, A07 y A10**, junto con **API1 y API8** en el proyecto anotado. **A05** se corrobora adicionalmente en la prueba de integración de TypeScript que usa el modelo real. La meta de cuatro categorías API sigue pendiente. El proyecto NestJS se conservó fuera del entrenamiento y no se utilizó para seleccionar umbrales. El escaneo oficial del proyecto docente requiere que se entregue el proyecto. [Prueba TypeScript](../tests/test_ml_pipeline.py) · [Evidencia NestJS](../data/metadata/nestjs_validation.json).

## Repetición

Los reportes de ejemplo de esta ejecución están en `reports/laboratorio-v2/demo/` y `reports/laboratorio-v2/nestjs/`. Los archivos completos permanecen locales porque incluyen evidencia extraída del código. Se registró la evidencia resumida sin fragmentos.

```bash
python -m training.evaluate_external reports/laboratorio-v2/demo/analisis.json --reference tests/fixtures/expected_lab_cases.json
python -m training.evaluate_external reports/laboratorio-v2/nestjs/analisis.json
```

El comparador asocia las predicciones con la ubicación anotada y compara las categorías de cada caso. El segundo comando genera solo un resumen funcional sin etiquetas externas.
