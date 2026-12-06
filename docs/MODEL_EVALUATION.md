# Evaluación del modelo

Se ajustaron Logistic Regression, Random Forest y Linear SVM con dos variantes por nivel. El binario se seleccionó por F1 positivo, macro-F1 y precisión, en ese orden. La selección multietiqueta usó macro-F1, micro-F1 y pérdida de Hamming, con la puerta binaria aplicada en validación. Los umbrales se buscaron en 0,40, 0,45, 0,50, 0,55 y 0,60. Cada nivel tiene su propio TF-IDF, escalador y estimador serializados. Se usó un modelo global debido al soporte independiente limitado por lenguaje.

| Variante binaria | Umbral | F1 positivo | Macro-F1 | Matriz TN, FP, FN, TP |
| --- | ---: | ---: | ---: | --- |
| Logistic Regression, C=0,5 | 0,40 | 0,676 | 0,463 | 4, 19, 5, 25 |
| Logistic Regression, C=2 | 0,40 | 0,687 | 0,574 | 9, 14, 7, 23 |
| Random Forest, profundidad 5 | 0,45 | 0,723 | 0,361 | 0, 23, 0, 30 |
| Random Forest, sin profundidad máxima | **0,40** | **0,753** | 0,549 | 5, 18, 1, 29 |
| Linear SVM, C=0,25 | 0,40 | 0,693 | 0,476 | 4, 19, 4, 26 |
| Linear SVM, C=1 | 0,40 | 0,696 | 0,564 | 8, 15, 6, 24 |

Random Forest de 100 árboles fue el binario seleccionado. Su macro-F1 fue menor que el de la segunda variante logística, de acuerdo con la prioridad dada al F1 positivo. Linear SVM multietiqueta con C=0,25 logró macro-F1 **0,694**, micro-F1 **0,581** y Hamming **0,082** en las nueve etiquetas activas de validación. Los márgenes SVM se transformaron de forma monótona. Los valores del árbol tampoco se calibraron como probabilidades. Los tiempos se registraron en un equipo y no se usaron para elegir. [Grid, métricas y umbrales completos](../src/vulnminer/resources/model_metadata.json) · [Cuaderno Model](../notebooks/04_model.ipynb).

La validación cruzada agrupada en entrenamiento del binario produjo F1 de 0,826, 0,744 y 0,714, con 353, 28 y 27 filas por pliegue. Esa asimetría refleja los tamaños de los grupos. El Nivel 2 usa validación agrupada reservada, pues algunas clases tienen un solo positivo disponible en ese conjunto.

## Prueba reservada

| Medida | Binario | Multietiqueta integrado |
| --- | ---: | ---: |
| Precisión positiva | 0,633 | Por categoría |
| Recall positivo | 1,000 | Por categoría |
| F1 positivo | 0,776 | — |
| Macro-F1 | 0,429 | 0,357 con positivos en prueba |
| Micro-F1 | — | 0,598 |
| Exactitud | 0,639 | 0,492 coincidencia exacta de etiquetas |
| Exactitud balanceada | 0,522 | — |
| ROC-AUC | 0,728 | — |
| Precisión promedio | 0,763 | — |
| Hamming | — | 0,035 |

| Referencia / predicción | Negativo | Positivo |
| --- | ---: | ---: |
| Negativo | 1 | 22 |
| Positivo | 0 | 38 |

El binario identificó los positivos del conjunto reservado, con elevada tasa de falsos positivos. En los 49 fragmentos JavaScript marcó todos como positivos, incluidos sus 16 negativos. En Python marcó los cuatro negativos y los cuatro positivos. TypeScript tuvo tres negativos y una sola exclusión correcta, por lo que la prueba no permite estimar sensibilidad para ese lenguaje. La única fila YAML positiva se marcó, con soporte insuficiente para generalizar. El cuaderno Assess lista las decisiones por ID, los errores de categoría y la matriz. [Cuaderno Assess](../notebooks/05_assess.ipynb).

A05 obtuvo F1 0,740 con 32 positivos y A01 0,400 con cinco. API8 obtuvo 1,000 con un solo positivo. A02, API5 y API7 quedaron sin etiquetas emitidas y tienen positivos de prueba. Los soportes, errores y métricas de las veinte categorías se registran en la matriz. [Cobertura OWASP](OWASP_COVERAGE.md).

## Ablación y comparación histórica

La señal estática aislada logró precisión 1,000, recall 0,184, F1 0,311 y macro-F1 0,454 en estas unidades. Produjo 31 falsos negativos. El binario supervisado y el integrado comparten la puerta binaria y, por tanto, sus resultados binarios. El segundo nivel agrega clasificación y las reglas agregan evidencia cuando corresponden. La CLI exige contexto API para publicar una etiqueta API. Assess mide el modelo de fragmentos antes de aplicar ese filtro de contexto de archivo.

La exactitud histórica de 1,00 correspondía a particiones contaminadas. La prueba actual permite observar errores entre grupos separados, con fuerte representación de A05 y negativos externos definidos respecto del aviso que corrigen. El F1 positivo, por sí solo, ocultaría la baja especificidad. [Análisis de independencia](DATA_LEAKAGE_ANALYSIS.md) · [Validación externa](EXTERNAL_VALIDATION.md).
