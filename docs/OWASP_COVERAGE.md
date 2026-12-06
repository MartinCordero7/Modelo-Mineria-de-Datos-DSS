# Cobertura OWASP

## Ampliación del corpus y API4

La cobertura activa conserva cinco categorías web y **API1, API2 y API8**. El corpus complementario incorporó 14 pares revisados de API4. Se destinaron 11 pares de 10 grupos de similitud al desarrollo y tres pares independientes a la reserva. En el desarrollo agrupado, el clasificador API4 de C obtuvo precisión 0,600, recall 0,500 y F1 0,545 en 24 referencias con alcance. En la reserva obtuvo **1 VP, 2 VN, 1 FP y 2 FN** antes de los filtros. La inferencia integrada omitió los tres positivos API4. La cuarta categoría sigue pendiente de corroboración y el catálogo de veinte entradas sigue vigente. [Datos y proveniencia](../data/metadata/complementary_sources.json) · [Evaluación independiente](../data/metadata/complementary_assessment.json).

## Evaluación focalizada de la cuarta categoría

**Cobertura activa:** cinco categorías web (**A02, A04, A07, A08 y A10**) y tres API (**API1, API2 y API8**). El catálogo mantiene las veinte entradas. El candidato API7 conserva esas categorías en la regresión por ubicación y queda experimental. En Postiz, las dos revisiones tuvieron contexto HTTP verificable. En la versión afectada, ni la salida API7 activa ni la experimental alcanzaron su umbral. Tampoco se abrió la puerta binaria. La cuarta categoría permanece pendiente. [Evidencia integrada](../data/metadata/fourth_api_assessment.json).

| Candidata | Grupos positivos / negativos de desarrollo en el corpus original | Evaluación de viabilidad |
| --- | ---: | --- |
| API3 | 2 / 3 | Salida activa, con falsos positivos en el par revisado del ensayo anterior. Requiere distinguir la autorización de propiedades de los controles de forma. |
| API4 | 1 / 1 | Sin salida validada. Los límites de recursos requieren conocer el alcance de la operación y sus cuotas. |
| API5 | 0 / 2 | Controles de rol disponibles y ausencia de positivos de desarrollo revisados. |
| **API7** | **3 / 1** | Salida activa, señal sintáctica existente para solicitudes salientes, avisos de alcance verificable y una pareja independiente completa. |
| API10 | 0 / 0 | Solo catálogo. Requiere referencias sobre la confianza y validación de respuestas de terceros. |

Los negativos cuentan únicamente con alcance documentado. El inventario de API3 anterior a la depuración por alcance incluye controles cuyo uso ya se cuestionó. La decisión de estudiar API7 se tomó con soporte y análisis estático de desarrollo antes de puntuar la reserva. [Inventario, grupos y modelos](../data/metadata/fourth_api_development.json) · [Definición OWASP API7](https://api-security.owasp.org/editions/2023/en/0xa7-server-side-request-forgery/).

## Seguimiento del contexto de autenticación

Con los pesos y umbrales de 2.0.1, la regresión anotada corrobora **A02, A04, A07, A08 y A10**, y **API1, API2 y API8**. El analizador conserva la unidad que declara la clave y registra la línea de una ruta que la usa en una llamada JWT verificada por AST. El contexto se aplica a API2 y la predicción proviene del clasificador. Los 25 hallazgos y las métricas binarias del proyecto anotado permanecen iguales. [Regresión por ubicación](../data/metadata/focused_api_assessment.json).

La recuperación controlada con la salida experimental de API3 marcó el caso del proyecto anotado como pendiente de revisión. En el nuevo par de referencia, esa salida también marcó la versión corregida al medirla sin filtros y ninguna de las estrategias integradas etiquetó API3. La cuarta categoría API permanece pendiente de corroboración con el sistema activo. La tabla de veinte categorías resume la evaluación histórica de los artefactos. [Evaluación de fusión](MODEL_EVALUATION.md#inferencia-con-api2-y-api3).

## Diagnóstico 2.0.2

La tabla de veinte categorías y la evidencia del modelo activo 2.0.1 continúan vigentes. La regresión experimental corroboró **A02, A04, A07, A08 y A10** en los mismos casos por ubicación, y solo **API8**. El sistema activo conserva **API1 y API8**. La meta de cuatro categorías API continúa pendiente. [Regresión con modelo real](../data/metadata/model_assessment_v2_0_2.json).

| Categoría en validación de desarrollo | Grupos positivos de ajuste del encabezado por alcance | Positivos de referencia | 2.0.1, categoría / filtro binario / ambos | Experimental, categoría / filtro binario / ambos |
| --- | ---: | ---: | ---: | ---: |
| API1:2023 | 1 tras excluir una anotación ambigua | 1 | 1 / 0 / 0 | 1 / 0 / 0 con el encabezado activo conservado |
| API2:2023 | 6 | 2 | 1 / 2 / 1 | 1 / 2 / 1 |
| API3:2023 | 2 | 1 | 0 / 0 / 0 | 1 / 0 / 0 |
| API8:2023 | 3 positivos, sin negativos de ajuste con alcance API8 | 1 | 1 / 1 / 1 | 1 / 1 / 1 con el encabezado activo conservado |

En la regresión por ubicación, el caso de API2 superó ambos umbrales con los dos modelos. La unidad de declaración de credenciales extraída no tenía contexto API y la inferencia dejó la categoría sin publicar. En el caso de API3, el candidato superó el umbral de categoría y el analizador aportó contexto API, pero la puerta binaria lo descartó. En validación, API3 también etiquetó su único negativo de referencia antes de la puerta. Un acierto aislado del encabezado tiene evidencia insuficiente para presentar la categoría como demostrada. [Resultados por etapa y soporte](../data/metadata/model_experiment_v2_0_2.json) · [Resultados por ubicación](../data/metadata/model_assessment_v2_0_2.json).

Para medir API2 y API3 sin tomar etiquetas desconocidas como negativas, el experimento usó controles de alcance y pares vinculados al aviso. Se registraron dos anotaciones nuevas sobre fragmentos existentes del entrenamiento, un caso de verificación de identidad en NextAuth y uno de acceso a campos multiselect en Keystone. El umbral de API3 se pudo calcular dejando fuera un grupo a la vez, con apenas dos grupos positivos y dos negativos. Las dos reservas nuevas no tienen referencia positiva API revisada. Sus resultados binarios no acreditan cobertura API adicional. [Revisión de etiquetas](../data/metadata/model_label_review_v2_0_2.json) · [OWASP API2](https://api-security.owasp.org/editions/2023/en/0xa2-broken-authentication/) · [OWASP API3](https://api-security.owasp.org/editions/2023/en/0xa3-broken-object-property-level-authorization/).

VULNMINER incluye las veinte categorías. El catálogo web usa las correspondencias CWE verificadas contra la vista 1450 de MITRE, versión 5.0, publicada como vista de OWASP 2025 RC1. El nombre de las categorías se contrastó con la publicación de OWASP 2025. Las correspondencias API son contextuales y documentan los casos de uso del proyecto. CWE-16 es una agrupación, por lo que no se emite como debilidad concreta. Los números de la tercera columna tienen prefijo CWE. [OWASP 2025](https://top10.owasp.org/2025/0x00_2025-Introduction/) · [OWASP API 2023](https://devguide.owasp.org/en/07-training-education/07-api-top-ten/) · [Vista MITRE](https://cwe.mitre.org/data/definitions/1450.html) · [CWE-16](https://cwe.mitre.org/data/definitions/16.html).

| ID | Nombre | CWE asociados | Entrenamiento / validación / prueba | Precisión | Recall | F1 | Evidencia funcional | Estado experimental | Limitación |
| --- | --- | --- | --- | ---: | ---: | ---: | --- | --- | --- |
| A01:2025 | Pérdida de control de acceso (Broken Access Control) | 22, 23, 36, 59, 61, 65, 200, 201, 219, 276, 281, 282, 283, 284, 285, 352, 359, 379, 402, 424, 425, 441, 497, 538, 540, 548, 552, 566, 601, 615, 639, 668, 732, 749, 862, 863, 918, 922, 1275 | 51 / 23 / 40 | 0,143 | 0,025 | 0,043 | Predicción correcta en Assess | Evaluada | Muestra cronológica de dos lenguajes |
| A02:2025 | Configuración de seguridad incorrecta (Security Misconfiguration) | 5, 11, 13, 15, 260, 315, 489, 526, 547, 611, 614, 776, 942, 1004, 1174 | 2 / 1 / 0 | — | — | — | gateway-cors, products-cors | Sin positivos de prueba | Sin soporte positivo en prueba |
| A03:2025 | Fallas en la cadena de suministro de software (Software Supply Chain Failures) | 447, 477, 1104, 1329, 1395 | 0 / 0 / 0 | — | — | — | — | Solo catálogo | Sin soporte positivo en prueba |
| A04:2025 | Fallas criptográficas (Cryptographic Failures) | 261, 296, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 332, 334, 335, 336, 337, 338, 340, 342, 347, 523, 757, 759, 760, 780, 916, 1240, 1241 | 6 / 1 / 4 | 0,000 | 0,000 | 0,000 | orders-weak-hash | Evaluada | Muestra cronológica de dos lenguajes |
| A05:2025 | Inyección (Injection) | 20, 74, 76, 77, 78, 79, 80, 83, 86, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 103, 104, 112, 113, 114, 115, 116, 129, 159, 470, 493, 500, 564, 610, 643, 644, 917 | 259 / 19 / 3 | 0,000 | 0,000 | 0,000 | Integración TypeScript | Evaluada | Muestra cronológica de dos lenguajes |
| A06:2025 | Diseño inseguro (Insecure Design) | 73, 183, 256, 266, 269, 286, 311, 312, 313, 316, 362, 382, 419, 434, 436, 444, 451, 454, 472, 501, 522, 525, 539, 598, 602, 628, 642, 646, 653, 656, 657, 676, 693, 799, 807, 841, 1021, 1022 | 10 / 1 / 2 | 0,000 | 0,000 | 0,000 | — | Evaluada | Muestra cronológica de dos lenguajes |
| A07:2025 | Fallas de autenticación (Authentication Failures) | 258, 259, 287, 288, 289, 290, 291, 293, 294, 295, 297, 298, 299, 300, 302, 303, 304, 305, 306, 307, 308, 309, 346, 350, 384, 521, 620, 640, 798, 940, 941, 1390, 1391, 1392, 1393 | 9 / 4 / 7 | 0,000 | 0,000 | 0,000 | users-credential-literal | Evaluada | Muestra cronológica de dos lenguajes |
| A08:2025 | Fallas en la integridad del software o de los datos (Software or Data Integrity Failures) | 345, 353, 426, 427, 494, 502, 506, 509, 565, 784, 829, 830, 915, 926 | 5 / 2 / 0 | — | — | — | orders-deserialization | Sin positivos de prueba | Sin soporte positivo en prueba |
| A09:2025 | Fallas en el registro, alerta y monitoreo de seguridad (Security Logging and Alerting Failures) | 117, 221, 223, 532, 778 | 1 / 1 / 0 | — | — | — | — | Sin positivos de prueba | Sin soporte positivo en prueba |
| A10:2025 | Manejo inadecuado de condiciones excepcionales (Mishandling of Exceptional Conditions) | 209, 215, 234, 235, 248, 252, 274, 280, 369, 390, 394, 396, 397, 460, 476, 478, 484, 550, 636, 703, 754, 755, 756 | 4 / 1 / 0 | — | — | — | orders-diagnostic-response | Sin positivos de prueba | Sin soporte positivo en prueba |
| API1:2023 | Autorización incorrecta a nivel de objeto (Broken Object Level Authorization - BOLA) | 639 | 2 / 1 / 1 | 0,000 | 0,000 | 0,000 | users-object-authorization | Evaluada | Referencia JsVul con alcance de autorización ambiguo |
| API2:2023 | Autenticación incorrecta (Broken Authentication) | 287, 306, 798 | 5 / 2 / 1 | 0,000 | 0,000 | 0,000 | — | Evaluada | Sin acierto en prueba ni demostración |
| API3:2023 | Autorización incorrecta a nivel de propiedades del objeto (Broken Object Property Level Authorization) | 915 | 1 / 1 / 1 | 0,000 | 0,000 | 0,000 | — | Evaluada | Sin acierto en prueba ni demostración |
| API4:2023 | Consumo ilimitado de recursos (Unrestricted Resource Consumption) | 770 | 1 / 0 / 1 | 0,000 | 0,000 | 0,000 | — | Sin clasificador validado | Un positivo en prueba |
| API5:2023 | Autorización incorrecta a nivel de función (Broken Function Level Authorization - BFLA) | 862 | 0 / 0 / 1 | 0,000 | 0,000 | 0,000 | — | Sin clasificador validado | Un positivo en prueba |
| API6:2023 | Acceso ilimitado a flujos de negocio sensibles (Unrestricted Access to Sensitive Business Flows) | 799 | 0 / 0 / 0 | — | — | — | — | Solo catálogo | Requiere contexto de negocio |
| API7:2023 | Falsificación de solicitudes del lado del servidor (Server Side Request Forgery - SSRF) | 918 | 1 / 2 / 1 | 0,000 | 0,000 | 0,000 | — | Evaluada | Un positivo en prueba |
| API8:2023 | Configuración de seguridad incorrecta (Security Misconfiguration) | 209, 489, 942 | 3 / 1 / 0 | — | — | — | gateway-cors, orders-diagnostic-response, products-cors | Sin positivos de prueba | Sin soporte positivo en prueba |
| API9:2023 | Gestión inadecuada del inventario de API (Improper Inventory Management) | — | 0 / 0 / 0 | — | — | — | — | Solo catálogo | Requiere inventario operativo |
| API10:2023 | Consumo inseguro de API (Unsafe Consumption of APIs) | — | 0 / 0 / 0 | — | — | — | — | Solo catálogo | Requiere revisar consumo externo |

La tabla muestra la versión 2.0.1. **Evaluada** requiere clasificador y positivos registrados en prueba. Los ceros indican que no se corroboraron positivos con el modelo y los umbrales congelados. Los casos funcionales de la tabla comparan etiqueta y ubicación en el escaneo o la prueba de integración. [Metadatos del modelo](../src/vulnminer/resources/model_metadata.json) · [Evidencia externa](../data/metadata/demo_validation_v2_0_1.json).

En la demostración anotada se corroboraron **A02, A04, A07, A08 y A10**, y **API1 y API8**. A05 está respaldada por la prueba de integración TypeScript. A01 tuvo un acierto en Assess, aunque perdió la corroboración del proyecto anotado respecto de 2.0.0. La cobertura API permanece en **dos de cuatro**. API2 y API3 tienen nuevos ejemplos en entrenamiento, validación y prueba, pero siguen sin corroboración en la prueba reservada o en la demostración. [Prueba de TypeScript](../tests/test_ml_pipeline.py) · [Comparación histórica](../data/metadata/assessment_v2_0_0.json).

La etiqueta API1 de dos pares JsVul requiere revisión de alcance. El aviso de OneUptime describe una elevación de rol y el de Strapi describe acceso a campos privados. Ambos incluyen CWE-639, que por sí solo no distingue autorización de objeto frente a función o propiedad. Se conservan para reproducir el experimento congelado y sus etiquetas no se cuentan como demostración. Corregir esos alcances y ampliar el soporte requiere otra validación y una prueba nueva. [OneUptime](https://nvd.nist.gov/vuln/detail/CVE-2024-29194) · [Strapi](https://strapi.io/blog/security-disclosure-of-vulnerabilities-cve-october-2025).
