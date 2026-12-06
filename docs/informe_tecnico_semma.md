# Informe técnico de VULNMINER

**Universidad de las Fuerzas Armadas ESPE · Ingeniería en Software · Desarrollo de Software Seguro**

## Problema y objetivo

El análisis manual de proyectos de microservicios requiere examinar código, rutas, manifiestos y configuración con contextos distintos. VULNMINER identifica unidades y prioriza posibles problemas mediante aprendizaje supervisado. El objetivo del laboratorio es evaluar esa capacidad con datos trazables, aplicar SEMMA y llevar los modelos a una CLI local.

## Metodología y dataset

Sample depuró las plantillas del proyecto e incorporó pares de Zenodo y JsVul y controles revisados de FastAPI y NestJS. La versión 2.0.1 contiene 706 registros, incluidos 265 negativos de referencia. Las particiones preservan proyectos, avisos CVE y GHSA y grupos de similitud. La prueba de 2.0.0 se apartó del nuevo desarrollo. Explore documenta la concentración que persiste en JavaScript e Inyección y el aumento de TypeScript. [Dataset](DATASET.md) · [Independencia de particiones](DATA_LEAKAGE_ANALYSIS.md) · [Cuadernos](../notebooks/).

## Arquitectura y transformaciones

La CLI descubre servicios, inventaría archivos y extrae unidades mediante AST de Python, Tree-sitter para JS/TS e inspección de configuraciones y contratos. Cada unidad tiene ubicación y contexto. Los dos pipelines usan TF-IDF con unigramas y bigramas más características numéricas de estructura y seguridad. Los transformadores se ajustan con entrenamiento y se reutilizan en validación, prueba y CLI. La clasificación se ejecuta con artefactos locales verificados por SHA-256. Los mapeos y las pistas sintácticas aportan evidencia para la revisión. Los reportes separan puntaje, impacto estimado y estado. [Diagramas editables](VULNMINER.drawio).

## Algoritmos, experimentos y resultados

Se compararon Logistic Regression, Random Forest y Linear SVM frente a Dummy. La selección binaria priorizó macro-F1 y exactitud balanceada, y eligió SVM para ambos niveles. En los 94 fragmentos de proyectos nuevos, el binario de 2.0.0 congelado marcó todas las filas como positivas. 2.0.1 redujo los falsos positivos de 47 a 6, pero cometió 44 falsos negativos. Su exactitud balanceada fue 0,468 y el MCC −0,108. El umbral mantuvo la decisión fijada por validación. [Evaluación y ablación](MODEL_EVALUATION.md).

## Integración y evaluación independiente

El wheel 2.0.1 se instaló y ejecutó desde la raíz de una arquitectura de cuatro servicios y un proyecto NestJS. Los reportes JSON y HTML contienen evidencia, ubicación y alcance. En 14 casos delimitados se observaron 8 VP, 3 VN, 0 FP y 3 FN. El proyecto NestJS pasó de 135 a 61 candidatos con el nuevo modelo y la corrección de decoradores. El volumen de candidatos no equivale a una tasa de falsos positivos porque el proyecto carece de referencia exhaustiva. [Uso y demostración](manual_usuario.md) · [Evaluación externa](EXTERNAL_VALIDATION.md) · [Cobertura OWASP](OWASP_COVERAGE.md).

## Limitaciones y conclusiones

El conjunto nuevo de prueba contiene JavaScript y TypeScript. Los negativos externos se refieren a la corrección de un aviso concreto. El recall de 6,38 % impide afirmar mejora general. Los fragmentos aislados tienen contexto limitado sobre flujo entre servicios y autorización efectiva. Se corroboraron cinco categorías web y dos API. El siguiente experimento requiere nuevas fuentes etiquetadas por ámbito de autorización y una prueba reservada que incluya proyectos API de Python.

## Referencias

- Guo, Y. y Khan, Z. A. Compilación de detección de vulnerabilidades a nivel de función o método, versión 2.0. [Zenodo](https://doi.org/10.5281/zenodo.13870382).
- Viszkok, T. y Hegedűs, P. JsVul, pares de JavaScript y TypeScript a nivel de función. [Zenodo](https://doi.org/10.5281/zenodo.18195839).
- OWASP Foundation. [OWASP Top 10:2025](https://top10.owasp.org/2025/0x00_2025-Introduction/) y [OWASP API Security Top 10:2023](https://api-security.owasp.org/editions/2023/en/).
- MITRE. [CWE 1450 para OWASP 2025](https://cwe.mitre.org/data/definitions/1450.html).
