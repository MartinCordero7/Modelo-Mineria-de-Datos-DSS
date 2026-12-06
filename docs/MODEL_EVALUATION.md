# Evaluación del modelo

## Representatividad del corpus

**Decisión.** Se conservan los modelos y umbrales de 2.0.1. El conjunto añadido mejora el soporte de API4 y la diversidad de lenguajes. La comparación no establece una mejora de generalización global. [Construcción del corpus complementario](DATASET.md#ampliación-experimental-de-representatividad).

Cada uno de los cuatro pliegues evaluó los mismos grupos para A, B y C. A ajustó solo con el desarrollo histórico. B ajustó solo con pares nuevos de API4. C combinó ambos. Se usó una configuración fija por algoritmo: Logistic Regression con C=0,5, Random Forest con profundidad 5 y Linear SVM con C=0,25, además de Dummy con clase mayoritaria por pliegue. Se fijó 0,50 como umbral experimental. El criterio de selección fue la AUC media por pliegue seguida de exactitud balanceada, MCC y macro-F1.

| Desarrollo fuera de pliegue | AUC media | AUC agrupada de predicciones | AP | BA | Macro-F1 | MCC | Precisión | Recall | Especificidad | AUC en proyectos nuevos |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A, Linear SVM | 0,573 | 0,626 | 0,721 | 0,598 | 0,572 | 0,189 | 0,739 | 0,519 | 0,677 | 0,570 |
| B, Logistic Regression | 0,537 | 0,595 | 0,699 | 0,537 | 0,502 | 0,115 | 0,658 | 0,921 | 0,153 | 0,570 |
| C, Linear SVM | 0,577 | 0,628 | 0,724 | 0,602 | 0,579 | 0,196 | 0,741 | 0,536 | 0,668 | 0,529 |
| Dummy C | 0,500 | 0,368 | 0,591 | 0,368 | 0,356 | −0,256 | 0,498 | 0,338 | 0,397 | 0,500 |

La columna agrupada reúne las puntuaciones obtenidas en los cuatro pliegues. Dummy usa una puntuación constante dentro de cada pliegue y la clase mayoritaria cambia en uno de ellos. Su AUC media de 0,500 refleja ausencia de discriminación. Añadir 22 filas de desarrollo bajó la proporción del grupo de 353 registros de 57,68 % a 55,68 % en la comparación. El aumento agregado de AUC de C fue pequeño y su AUC en el subconjunto nuevo bajó de 0,570 a 0,529. B solo ve positivos API4 durante el ajuste y sus resultados en otras categorías tienen ese alcance limitado. [Matrices, métricas por pliegue y sensibilidad por categoría](../data/metadata/complementary_validation.json).

| Reserva de seis fragmentos y tres proyectos | VN / FP / FN / VP | ROC-AUC | AP | BA | Macro-F1 | MCC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Modelo activo | 2 / 1 / 3 / 0 | 0,444 | 0,556 | 0,333 | 0,250 | −0,447 |
| A | 3 / 0 / 3 / 0 | 0,444 | 0,556 | 0,500 | 0,333 | 0,000 |
| B | 2 / 1 / 2 / 1 | 0,556 | 0,722 | 0,500 | 0,486 | 0,000 |
| C | 2 / 1 / 2 / 1 | 0,444 | 0,556 | 0,500 | 0,486 | 0,000 |
| Dummy histórico | 0 / 3 / 0 / 3 | 0,500 | 0,500 | 0,500 | 0,333 | 0,000 |

En la reserva, B y C obtuvieron precisión 0,500, recall 0,333 y especificidad 0,667. El candidato C mantuvo las categorías previas en el proyecto de demostración y pasó de 8 a 7 verdaderos positivos binarios en los 14 casos revisados. En la evaluación de API4 sin puerta ni contexto, B y C ordenaron correctamente dos pares de tres y ambos marcaron el positivo y la corrección de tsParticles. Cada uno acumuló 1 VP, 2 VN, 1 FP y 2 FN por categoría. Las seis unidades se extrajeron, pero el analizador careció de evidencia suficiente de contexto API en esas unidades. La inferencia integrada emitió cero API4. [Reserva, rutas, puntuaciones y regresión](../data/metadata/complementary_assessment.json).

Los seis fragmentos reservados permiten contrastar los resultados por proyecto y por par. El tamaño de la reserva y la concentración de las adiciones en API4 limitan las conclusiones sobre generalización. El control no aísla el efecto de composición del efecto de añadir más datos. Los artefactos de ensayo permanecen locales y no se cargan desde la CLI activa.

```bash
python -m training.build_complementary_dataset
python -m training.compare_corpora development
python -m training.compare_corpora assessment
python -m training.create_notebooks --execute --phase 01_sample --phase 02_explore --phase 04_model --phase 05_assess
```

## Cuarta categoría API: experimento API7

API7 tenía una salida activa, una señal de solicitudes salientes y tres grupos positivos de desarrollo. Se añadió únicamente un par de Audiobookshelf al conjunto experimental. Dos pares de Sentry y NextChat ya presentes recibieron anotaciones API7 verificadas. Un control de lista de dominios ya existente se incluyó con alcance limitado al destino inicial. Los **706 registros y 265 negativos** del corpus publicado conservan sus huellas y particiones. El ajuste experimental usa once filas, seis positivas y cinco negativas, repartidas en siete grupos de similitud. [Plan y fuentes de etiquetas](../data/metadata/fourth_api_sources.json).

Se comparó la salida API7 activa con una única regresión logística específica, C=0,5, que usa el pipeline existente. El candidato se midió dejando fuera un grupo a la vez. Se fijó su umbral de 0,451142 con esas puntuaciones. Los resultados del activo en desarrollo incluyen filas que vio durante su ajuste original. [Métricas y distribuciones de desarrollo](../data/metadata/fourth_api_development.json).

| Desarrollo por categoría | VN / FP / FN / VP | Precisión | Recall | F1 | ROC-AUC | Pares ordenados |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Salida API7 activa | 4 / 1 / 5 / 1 | 0,500 | 0,167 | 0,250 | 0,567 | 3 / 4 |
| Candidato, fuera de grupo | 2 / 3 / 1 / 5 | 0,625 | 0,833 | 0,714 | 0,533 | 4 / 4 |

Las puntuaciones del candidato en desarrollo se superponen. Las medianas se sitúan en 0,517 para positivos y 0,521 para negativos. El mayor recall trae dos falsos positivos adicionales y la ROC-AUC disminuye.

En la reserva de Postiz, el analizador extrajo la función exportada asociada a un import de `next/server` en ambas revisiones. El contexto permite evaluar API7 y la etiqueta sigue dependiendo del clasificador. En la revisión afectada, el binario puntuó **0,404**, por debajo del umbral activo **0,465**. La salida activa API7 puntuó **0,367** frente al umbral **0,500**. El candidato obtuvo **0,370** frente a **0,451**. Ambos produjeron **1 VN, 0 FP, 1 FN y 0 VP** en la clasificación de categoría y en el escaneo integrado. La separación de 0,002 entre las puntuaciones del candidato en un único par no acredita discriminación general. [Medición por etapa y ubicación](../data/metadata/fourth_api_assessment.json) · [Convención de middleware de Next.js](https://nextjs.org/docs/15/pages/api-reference/file-conventions/middleware).

En la regresión, el candidato superó su umbral de categoría en el caso anotado de API7, con la puerta binaria cerrada. Emitió nueve etiquetas API7 en otras unidades. Seis corresponden a ubicaciones con otras etiquetas en la referencia y tres quedan fuera de la prueba anotada. Se conservaron los pesos y umbrales publicados. API7 sigue pendiente de demostración independiente.

```bash
python -m training.fourth_api development
python -m training.fourth_api assessment
python -m training.create_notebooks --execute --phase 04_model --phase 05_assess
```

Las cuatro fuentes completas se guardan en `data/local/fourth_api/sources/`. El manifiesto indica repositorio, ruta, revisión, nombre local y SHA-256. Para recuperarlas, use `https://raw.githubusercontent.com/{project}/{revision}/{path}` y guarde cada respuesta con el nombre registrado. Los experimentos verifican las huellas y guardan el candidato en `data/local/fourth_api/api7_candidate.joblib`.

## Seguimiento focalizado

**Decisión.** Se mantienen los artefactos binario y multietiqueta de 2.0.1, sus umbrales y la puerta binaria. Se incorpora la corrección del contexto de autenticación. La inferencia paralela y la recuperación controlada de API3 quedan disponibles como alternativas experimentales en el motor.

### Grupo dominante

Se mantuvo la misma representación y el Linear SVM activo con C=0,25. Los 515 fragmentos de ajuste conservan sus grupos. Se usaron los mismos cuatro pliegues y 97 fragmentos de validación. El control reajusta el umbral con puntuaciones fuera de pliegue. La fila «activo» reproduce el umbral publicado. Cada ponderación usa masa total comparable con el ajuste original. El muestreo asigna una cuota igual por grupo y permite reemplazo en grupos menores. La combinación compensa el peso de cada clase después de aplicar la ponderación del grupo.

| Estrategia | AUC | AP | BA | Macro-F1 | MCC | Recall | Especificidad | VN / FP / FN / VP | AUC media por pliegue |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Activo | 0,585 | 0,610 | 0,638 | 0,638 | 0,276 | 0,667 | 0,609 | 28 / 18 / 17 / 34 | — |
| Control con umbral OOF | 0,585 | 0,610 | 0,610 | 0,608 | 0,221 | 0,569 | 0,652 | 30 / 16 / 22 / 29 | 0,552 |
| Inversa al tamaño | 0,602 | 0,622 | 0,564 | 0,539 | 0,150 | 0,824 | 0,304 | 14 / 32 / 9 / 42 | 0,505 |
| Inversa a la raíz del tamaño | 0,612 | 0,626 | 0,585 | 0,561 | 0,199 | 0,843 | 0,326 | 15 / 31 / 8 / 43 | 0,534 |
| Muestreo por grupos | 0,607 | 0,654 | 0,536 | 0,519 | 0,078 | 0,745 | 0,326 | 15 / 31 / 13 / 38 | 0,530 |
| Inversa a la raíz y balance de clases | 0,614 | 0,629 | 0,568 | 0,559 | 0,146 | 0,745 | 0,391 | 18 / 28 / 13 / 38 | 0,534 |
| Sin el grupo dominante, diagnóstico | 0,595 | 0,626 | 0,570 | 0,565 | 0,146 | 0,706 | 0,435 | 20 / 26 / 15 / 36 | 0,500 |

El grupo concentra 353 de 515 filas y el 64,2 % de la masa efectiva con balance de clases del control. Las ponderaciones cambian las métricas. La mejor AUC de validación pasa de 0,585 a 0,614, pero la AUC por pliegue baja y la mejor BA ponderada queda en 0,585. En JsVul de validación la AUC varía entre 0,480 y 0,531, con 0,518 en el control. La exclusión diagnóstica reduce la AUC media por pliegue de 0,552 a 0,500. Estos resultados no sostienen que reducir o eliminar ese grupo produzca una mejora consistente en grupos independientes. Ninguna variante cumplió los criterios fijados antes de la reserva API. La exclusión siempre tuvo carácter diagnóstico. [Evidencia por pliegue](../data/metadata/group_weighting_followup.json) · [Cuaderno Model](../notebooks/04_model.ipynb).

La puerta de promoción exige AUC de al menos 0,60, mejora de BA de al menos 0,01 frente al activo, MCC superior, macro-F1 igual o superior, pérdidas máximas de 0,03 en sensibilidad y especificidad, ranking agrupado igual o superior, cinco categorías web, cuatro API y ausencia de regresiones.

### Inferencia con API2 y API3

A mantiene la puerta binaria. B admite categorías válidas con puntuaciones supervisadas aunque el binario rechace. C limita ese desacuerdo a API3 con un umbral propio y contexto de API extraído de código fuente. Todo desacuerdo emitido queda pendiente de revisión. Para elegir un umbral se requerían dos grupos positivos y dos negativos de alcance API3, una recuperación API3 adicional, como máximo un FP binario adicional y cero FP API3 adicionales entre los casos de alcance verificado. La validación aporta un grupo por clase y ningún punto de corte cumple los objetivos observados. Los umbrales diagnósticos de C son los ya establecidos para cada clasificador de categoría, 0,50 para el activo y 0,131093 para el experimental 2.0.2. El binario permanece fijo en los tres modos.

| Validación de desarrollo, 97 fragmentos | VN / FP / FN / VP | Precisión | Recall | Macro-F1 | BA | MCC | Pendientes / desacuerdos |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A, ambos clasificadores de categoría | 28 / 18 / 17 / 34 | 0,654 | 0,667 | 0,638 | 0,638 | 0,276 | 38 / 0 |
| B, ambos clasificadores de categoría | 4 / 42 / 0 / 51 | 0,548 | 1,000 | 0,434 | 0,543 | 0,218 | 79 / 41 |
| C, categorías activas | 28 / 18 / 17 / 34 | 0,654 | 0,667 | 0,638 | 0,638 | 0,276 | 38 / 0 |
| C, clasificador API3 experimental | 27 / 19 / 15 / 36 | 0,655 | 0,706 | 0,646 | 0,646 | 0,295 | 41 / 3 |

C con el clasificador experimental recuperó dos positivos binarios y un negativo de validación. Ninguno de esos positivos tiene API3 como verdad de referencia. En la reserva independiente, A y C produjeron **4 VN / 0 FP / 4 FN / 0 VP**, con BA 0,500, macro-F1 0,333 y cero pendientes. B produjo **0 VN / 4 FP / 0 FN / 4 VP**, con BA 0,500, macro-F1 0,333 y ocho pendientes. Al evaluar solo la categoría en esa reserva, API2 obtuvo un acierto, una falsa alerta y dos omisiones. El clasificador API3 activo omitió el positivo. El experimental marcó el positivo y su corrección. Los fragmentos aislados carecían de contexto HTTP reconocido. Estas cifras corresponden a cuatro pares de alcance documentado. [Validación de fusión](../data/metadata/focused_api_development.json) · [Reserva y regresión](../data/metadata/focused_api_assessment.json).

La regresión con el proyecto anotado mantuvo 8 VP, 3 VN, 0 FP y 3 FN con la puerta binaria. El enlace JWT recupera API2 y mantiene cinco categorías web y tres API. C con el clasificador experimental de API3 recuperó la cuarta categoría solo en esa regresión y añadió un FP entre los casos anotados. Su desempeño en validación y en la reserva impide promoverlo. [Resultados OWASP](OWASP_COVERAGE.md) · [Cuaderno Assess](../notebooks/05_assess.ipynb).

### Reproducibilidad

En dos serializaciones Joblib de 2.0.2 los flujos descomprimidos tuvieron 100.795 bytes y difirieron en cuatro posiciones pertenecientes a `_stop_words_id` de los dos vectorizadores TF-IDF. Es un identificador de caché asociado al proceso. Al igualar temporalmente ese campo en memoria, las serializaciones de diagnóstico coincidieron byte por byte. Los artefactos originales y su verificación SHA-256 se conservan. Las predicciones y métricas reproducidas de 2.0.2 sí coincidían.

```bash
python -m training.group_weighting
python -m training.focused_api_evaluation development
python -m training.focused_api_evaluation assessment
python -m training.create_notebooks --execute --phase 04_model --phase 05_assess
```

## Diagnóstico y candidato experimental 2.0.2

**Decisión.** Se conserva VULNMINER 2.0.1 como modelo activo. La regresión logística experimental preservó las cinco categorías web corroboradas en el proyecto anotado. En validación perdió exactitud balanceada y en la reserva complementaria cambió 14 falsos positivos por 16 falsos negativos adicionales frente al modelo activo. La cobertura API del candidato integrado fue una de cuatro.

### Separación de las puntuaciones y calidad de los datos

- En los 97 fragmentos de validación de desarrollo, el modelo activo obtuvo ROC-AUC **0,585** y Average Precision **0,610** con prevalencia **0,526**. Las medianas fueron 0,457 para negativos y 0,496 para positivos. Los intervalos intercuartílicos respectivos fueron 0,397–0,538 y 0,410–0,600. En JsVul, las medianas fueron 0,422 y 0,421, con ROC-AUC **0,518**. Un cambio monotónico de calibración preservaría ese orden.
- El grupo dominante reúne 353 de los 515 fragmentos de entrenamiento y 265 positivos. Pertenece a Zenodo 13870382. El entrenamiento tiene 101 negativos y 282 positivos de esa fuente. En validación hay 15 y 21. La mediana de caracteres pasa de 386 a 711. La señal de consulta SQL dinámica aparece en 1,9 % y 18,6 %, respectivamente. La longitud aislada tuvo ROC-AUC 0,498. Los coeficientes de mayor magnitud incluyen nombres específicos del código y tokens generales. Esto respalda dependencia léxica y cambio de distribución. El experimento no identifica causalidad por fuente, nombre o familia individual.
- Dieciocho IDs se revisaron con muestreo por clase, fuente y pertenencia al grupo dominante. Los negativos de pares acreditan la corrección del aviso que los originó. Se detectaron cuatro firmas léxicas con etiquetas binarias opuestas en cada partición, pese a que los duplicados exactos incompatibles ya se habían retirado. Una representación que borra detalles de la corrección puede volver indistinguibles algunos pares. El corpus base conserva 706 filas y 265 negativos con alcance documentado. [Revisión de etiquetas](../data/metadata/model_label_review_v2_0_2.json).
- La calibración sigmoide supervisada se ensayó con predicciones fuera de pliegue y se midió en validación. Su Brier fue 0,265 y su log loss 0,746. El prior constante obtuvo 0,269 y 0,734. La señal para adoptar calibración fue insuficiente. La inferencia reproduce las puntuaciones del artefacto serializado con los analizadores reales. Se descartó una incompatibilidad de serialización en los casos comprobados.

Las distribuciones por idioma, fuente y categoría, perfiles de variables, curvas ROC y precisión–recall y métricas por umbral están en el diagnóstico reproducible. [Diagnóstico completo](../data/metadata/model_diagnosis_v2_0_2.json) · [Cuaderno Model](../notebooks/04_model.ipynb).

### Ablación y selección congelada

Se evaluaron **160 configuraciones** de Logistic Regression, Random Forest y Linear SVM con los mismos cuatro pliegues agrupados. El grupo dominante queda solo en un pliegue. Los tamaños son 353, 54, 55 y 53. Se compararon pesos por clase y por grupo, regularización o profundidad, y aprendizaje contrastivo para los modelos lineales. El aprendizaje contrastivo añade al ajuste las diferencias de características de pares completos y sus inversas, con peso 0,5 del miembro de menor peso. En inferencia se evalúa un fragmento individual.

La selección combina ROC-AUC medio por pliegue, exactitud balanceada fuera de pliegue y orden de los pares, con medio crédito ante empate. MCC y macro-F1 sirven como desempates. El punto operativo solo admite sensibilidad y especificidad fuera de pliegue de al menos 0,20 y maximiza la distancia vertical de la curva ROC. El candidato congelado fue **Logistic Regression, C=0,5, clases balanceadas, contraste de pares, representación original y umbral 0,445175**. En el pliegue dominante su ROC-AUC fue 0,505. En validación ordenó correctamente 23 de 38 pares, frente a 26 del activo.

| Mejor variante por representación | Algoritmo | ROC-AUC OOF | Exactitud balanceada OOF | MCC OOF | Pares a favor / empates de 140 |
| --- | --- | ---: | ---: | ---: | ---: |
| TF-IDF y sintaxis original, incluida longitud | Logistic Regression | 0,616 | 0,616 | 0,268 | 71 / 1 |
| TF-IDF léxico | Logistic Regression | 0,598 | 0,606 | 0,216 | 67 / 8 |
| Sintaxis sin longitud | Random Forest | 0,483 | 0,551 | 0,140 | 3 / 133 |
| AST estructural sin nombres | Random Forest | 0,548 | 0,572 | 0,155 | 67 / 11 |
| TF-IDF, sintaxis sin longitud y AST | Random Forest | 0,557 | 0,581 | 0,157 | 69 / 9 |

La mejor variante Linear SVM obtuvo ROC-AUC OOF 0,595 y 74 de 140 pares a favor. Las cifras OOF se usaron para seleccionar y ajustar el punto operativo. La validación de 97 filas se reutilizó como conjunto de desarrollo para comparar el candidato fijado con 2.0.1. También había servido para seleccionar el modelo 2.0.1. [Configuraciones y criterio de promoción](../data/metadata/model_experiment_v2_0_2.json) · [Cuaderno Modify](../notebooks/03_modify.ipynb).

### Validación y evaluación independiente

Las columnas se comparan dentro de cada bloque. Matrices en orden **VN / FP / FN / VP**.

| Medida | Validación 2.0.1 | Validación candidato | Validación Dummy | Reserva complementaria 2.0.1 | Reserva complementaria candidato | Reserva complementaria Dummy |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| VN / FP / FN / VP | 28 / 18 / 17 / 34 | 25 / 21 / 23 / 28 | 0 / 46 / 0 / 51 | 45 / 32 / 41 / 36 | 59 / 18 / 57 / 20 | 0 / 77 / 0 / 77 |
| Precisión | 0,654 | 0,571 | 0,526 | 0,529 | 0,526 | 0,500 |
| Recall | 0,667 | 0,549 | 1,000 | 0,468 | 0,260 | 1,000 |
| F1 positivo | 0,660 | 0,560 | 0,689 | 0,497 | 0,348 | 0,667 |
| Macro-F1 | 0,638 | 0,546 | 0,345 | 0,524 | 0,480 | 0,333 |
| Exactitud balanceada | 0,638 | 0,546 | 0,500 | 0,526 | 0,513 | 0,500 |
| MCC | 0,276 | 0,092 | 0,000 | 0,052 | 0,030 | 0,000 |
| Especificidad | 0,609 | 0,543 | 0,000 | 0,584 | 0,766 | 0,000 |
| Tasa de falsos positivos | 0,391 | 0,457 | 1,000 | 0,416 | 0,234 | 1,000 |
| Tasa de falsos negativos | 0,333 | 0,451 | 0,000 | 0,532 | 0,740 | 0,000 |
| ROC-AUC | 0,585 | 0,580 | 0,500 | 0,529 | 0,524 | 0,500 |
| Average Precision | 0,610 | 0,614 | 0,526 | 0,547 | 0,543 | 0,500 |

La primera reserva aportó cuatro fragmentos de dos proyectos. Sus matrices fueron **1 / 1 / 2 / 0** para 2.0.1, **2 / 0 / 2 / 0** para el candidato y **0 / 2 / 0 / 2** para Dummy. Dado ese tamaño se midió el mismo artefacto congelado, con el mismo umbral, en un lote complementario de **154 fragmentos**, **77 pares** y **60 proyectos**. El candidato ordenó correctamente 47 pares frente a 49 del modelo activo. Ambas reservas son JavaScript y de la misma colección. La proximidad al azar y las variaciones entre pliegues limitan la generalización. [Primera reserva](../data/metadata/model_assessment_v2_0_2.json) · [Reserva complementaria](../data/metadata/model_supplemental_v2_0_2.json) · [Cuaderno Assess](../notebooks/05_assess.ipynb).

La evidencia respalda un problema de representación y de distribución. La búsqueda de hiperparámetros y el contraste no resolvieron la superposición. El soporte independiente sigue siendo insuficiente para atribuir el resultado a sobreajuste o subajuste como causas exclusivas. Los márgenes del Linear SVM activo se interpretan como puntuaciones, y las salidas del candidato logístico tampoco se anuncian como probabilidades calibradas.

### Reproducción

```bash
python -m training.diagnose_model
python -m training.experiment_model
python -m training.assess_candidate
python -m training.assess_candidate --supplemental
python -m training.create_notebooks --execute --phase 03_modify --phase 04_model --phase 05_assess
```

El candidato queda en `data/local/v2_0_2/candidate.joblib` con SHA-256 en el registro de desarrollo. Cargue únicamente el artefacto local de confianza generado por el experimento. La evaluación complementaria comprueba que coincide con el candidato de la primera reserva. El repositorio distribuye resultados, huellas e instrucciones de reconstrucción.

Una segunda ejecución reprodujo la configuración elegida, los umbrales, las métricas de validación y las puntuaciones exactas en los 770 fragmentos de ajuste, validación y ambas reservas. La serialización produjo una huella distinta. La huella de integridad identifica cada artefacto congelado, y cada evaluación debe acompañarse de su propio manifiesto.

## Experimento incremental 2.0.1

La selección binaria se basó en el promedio de macro-F1 y exactitud balanceada. MCC, el menor valor entre sensibilidad y especificidad y precisión sirvieron para desempatar. Se compararon dos configuraciones de cada algoritmo, pesadas o sin pesar por clase y con o sin peso inverso a la raíz del tamaño del grupo. Se evaluaron puntos de corte entre puntajes distintos de validación. Dummy predijo la clase mayoritaria del entrenamiento como referencia.

| Mejor variante por algoritmo en validación | Umbral | Macro-F1 | Exactitud balanceada | MCC | Recall | Tasa de falsos positivos |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| logistic_regression | 0,459 | 0,619 | 0,620 | 0,240 | 0,588 | 34,78 % |
| random_forest | 0,666 | 0,601 | 0,617 | 0,246 | 0,451 | 21,74 % |
| svm | 0,465 | 0,638 | 0,638 | 0,276 | 0,667 | 39,13 % |
| dummy | — | 0,345 | 0,500 | 0,000 | 1,000 | 100,00 % |

Se seleccionó Linear SVM con C=0,25, pesos por clase balanceados y umbral de **0,465148**. Su criterio conjunto en validación superó al Dummy. Linear SVM con C=0,25 también ganó la comparación multietiqueta. El umbral de publicación depende de la etiqueta y se conserva en los metadatos.

| Medida | 2.0.0, prueba histórica | 2.0.0 congelado en la prueba nueva | 2.0.1, misma prueba nueva | Dummy, misma prueba nueva |
| --- | ---: | ---: | ---: | ---: |
| Exactitud | 0,639 | 0,500 | 0,468 | 0,500 |
| Precisión | 0,633 | 0,500 | 0,333 | 0,500 |
| Recall | 1,000 | 1,000 | 0,064 | 1,000 |
| F1 positivo | 0,776 | 0,667 | 0,107 | 0,667 |
| Macro-F1 | 0,429 | 0,333 | 0,364 | 0,333 |
| Exactitud balanceada | 0,522 | 0,500 | 0,468 | 0,500 |
| MCC | 0,166 | 0,000 | -0,108 | 0,000 |
| Especificidad | 0,043 | 0,000 | 0,872 | 0,000 |
| Tasa de falsos positivos | 0,957 | 1,000 | 0,128 | 1,000 |
| ROC-AUC | 0,728 | 0,437 | 0,521 | 0,500 |
| VN / FP / FN / VP | 1 / 22 / 0 / 38 | 0 / 47 / 0 / 47 | 41 / 6 / 44 / 3 | 0 / 47 / 0 / 47 |

Las columnas de la prueba nueva usan los mismos 94 fragmentos. 2.0.0 predijo como positivos los 94. 2.0.1 redujo los falsos positivos de 47 a 6 y solo detectó 3 de los 47 positivos. El MCC negativo y ROC-AUC cercano a 0,5 indican que **no se demostró mejor discriminación general**. Se conservó el umbral fijado en validación. La prueba histórica usa una población diferente y solo se incluye como referencia.

En la prueba nueva, 84 fragmentos son TypeScript y 10 JavaScript. La prueba no representa Python ni configuración. La comparación se limita a esos lenguajes y al alcance de cada corrección de referencia. El micro-F1 multietiqueta fue **0,029** y el macro-F1 con soporte positivo **0,004**. Los nuevos ejemplos API2 y API3 ya tienen soporte en cada partición, pero la puerta y la clasificación no los corroboraron en prueba.

De los seis falsos positivos, uno activó la señal de SQL dinámico. Ninguno activó las señales de autenticación ni de autorización de objeto. Los perfiles no atribuyen causalidad y sugieren que los falsos positivos también comparten señales léxicas o estructurales generales. La prueba se compone de pares de función corregida y previa, donde son frecuentes diferencias locales con mucho contexto compartido. [Métricas, perfiles de error y umbrales](../src/vulnminer/resources/model_metadata.json) · [Cuaderno Assess](../notebooks/05_assess.ipynb).

## Resultados históricos 2.0.0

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
