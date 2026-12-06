# Informe técnico de VULNMINER

**Universidad de las Fuerzas Armadas ESPE · Ingeniería en Software · Desarrollo de Software Seguro**

## Problema y objetivo

El análisis manual de proyectos de microservicios requiere examinar código, rutas, manifiestos y configuración con contextos distintos. VULNMINER identifica unidades y prioriza posibles problemas mediante aprendizaje supervisado. El objetivo del laboratorio es evaluar esa capacidad con datos trazables, aplicar SEMMA y llevar los modelos a una CLI local.

## Metodología y dataset

Sample depuró las plantillas del proyecto e incorporó pares documentados de corrección de Zenodo. Tras controlar duplicación exacta y estructural, quedaron 522 registros, incluidos 158 negativos de referencia. Las particiones preservan proyectos externos, avisos CVE y grupos de similitud. Explore documenta el predominio de JavaScript e Inyección y la baja representación de TypeScript y configuración. [Dataset](DATASET.md) · [Independencia de particiones](DATA_LEAKAGE_ANALYSIS.md) · [Cuadernos](../notebooks/).

## Arquitectura y transformaciones

La CLI descubre servicios, inventaría archivos y extrae unidades mediante AST de Python, Tree-sitter para JS/TS e inspección de configuraciones y contratos. Cada unidad tiene ubicación y contexto. Los dos pipelines usan TF-IDF con unigramas y bigramas más características numéricas de estructura y seguridad. Los transformadores se ajustan con entrenamiento y se reutilizan en validación, prueba y CLI. La clasificación se ejecuta con artefactos locales verificados por SHA-256. Los mapeos y las pistas sintácticas aportan evidencia para la revisión. Los reportes separan puntaje, impacto estimado y estado. [Diagramas editables](VULNMINER.drawio).

## Algoritmos, experimentos y resultados

Se compararon Logistic Regression, Random Forest y Linear SVM. Random Forest obtuvo el mejor F1 positivo del binario en validación y Linear SVM fue elegido para el nivel multietiqueta por macro-F1. En 61 unidades reservadas el sistema obtuvo F1 binario 0,776, macro-F1 binario 0,429 y micro-F1 multietiqueta 0,598. Se observaron 22 falsos positivos y ningún falso negativo binario en la prueba. El protocolo de la línea base produjo métricas históricas de 1,00 con contaminación de datos. El nuevo protocolo muestra límites de generalización que esas métricas ocultaban. [Evaluación y ablación](MODEL_EVALUATION.md).

## Integración y evaluación independiente

El wheel se instaló y ejecutó desde la raíz de una arquitectura de cuatro servicios y un proyecto NestJS. Los reportes JSON y HTML contienen evidencia, ubicación y alcance. En 14 casos manualmente delimitados se observaron 9 VP, 2 VN, 1 FP y 2 FN. El proyecto NestJS no presentó una referencia exhaustiva y sus hallazgos quedan disponibles para inspección. La documentación diferencia categorías evaluadas, corroboradas y pendientes. [Uso y demostración](manual_usuario.md) · [Evaluación externa](EXTERNAL_VALIDATION.md) · [Cobertura OWASP](OWASP_COVERAGE.md).

## Limitaciones y conclusiones

El corpus externo está concentrado en funciones JavaScript y los negativos se refieren a la corrección de un aviso concreto. La especificidad binaria en la prueba fue baja y hay categorías sin positivos en validación o prueba. El análisis estático de fragmentos no modela por completo el flujo entre servicios, la configuración efectiva ni los controles de negocio. Se corroboraron dos categorías API, por debajo de las cuatro requeridas. El trabajo entrega una CLI reproducible con métricas verificables y una base para incorporar más casos independientes de API y calibrar el modelo con validación futura.

## Referencias

- Guo, Y. y Khan, Z. A. Compilación de detección de vulnerabilidades a nivel de función o método, versión 2.0. [Zenodo](https://doi.org/10.5281/zenodo.13870382).
- OWASP Foundation. [OWASP Top 10:2025](https://top10.owasp.org/2025/0x00_2025-Introduction/) y [OWASP API Security Top 10:2023](https://api-security.owasp.org/editions/2023/en/).
- MITRE. [CWE 1450 para OWASP 2025](https://cwe.mitre.org/data/definitions/1450.html).
