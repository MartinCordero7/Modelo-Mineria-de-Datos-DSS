# INFORME TÉCNICO: PROYECTO VULNMINER
## Minería de Datos Aplicada a la Clasificación de Vulnerabilidades en Arquitecturas de Microservicios

**Institución:** Universidad de las Fuerzas Armadas ESPE  
**Departamento:** Ciencias de la Computación  
**Carrera:** Ingeniería en Software  
**Asignatura:** Desarrollo de Software Seguro  
**Docente:** Prof. Geovanny Cudco  
**Fecha:** Noviembre 2026  

---

## 1. Resumen Ejecutivo

El presente informe documenta el diseño, experimentación e implementación de **VULNMINER**, una herramienta de minería de datos y análisis estático inteligente orientada a clasificar vulnerabilidades de software en arquitecturas distribuidas de microservicios conforme a **OWASP Top 10:2025** y **OWASP API Security Top 10:2023**.

El desarrollo se fundamenta de forma estricta en la metodología **SEMMA** (*Sample, Explore, Modify, Model, Assess*), cumpliendo la restricción académica de prescindir de Modelos de Lenguaje Grandes (LLM) y superando las soluciones ingenuas basadas en búsquedas de cadenas o expresiones regulares fijas. Mediante un clasificador supervisado jerárquico (Nivel 1: Random Forest binario; Nivel 2: Regresión Logística multietiqueta) alimentado por un pipeline híbrido de vectorización léxica (TF-IDF sublinear) y 16 características sintáctico-estructurales de seguridad, VULNMINER alcanza un **F1-Score de 93.98% y ROC-AUC de 96.15%** en la detección de vulnerabilidades sobre un conjunto de prueba independiente (*Test Set*) agrupado por proyectos.

---

## 2. Desarrollo Metodológico SEMMA

### 2.1 Fase 1: Sample (Muestreo y Selección de Datos)
El objetivo de la fase Sample fue construir un conjunto de datos representativo, etiquetado y con trazabilidad documental verificable.

- **Población y Fuentes:** Se recolectaron muestras de cuatro repositorios públicos y controlados:
  1. *NIST SARD (Software Assurance Reference Dataset):* Casos de prueba atómicos con pares *flawed* y *fixed* para inyecciones SQL, comandos de sistema operativo, path traversal y algoritmos criptográficos débiles.
  2. *OWASP Benchmark & Vulnerable Apps (NodeGoat, Juice Shop):* Controladores y servicios representativos de aplicaciones web y APIs modernas en JavaScript y Python.
  3. *GitHub Security Advisories (CVEs documentados):* Fragmentos extraídos de *commits* de vulnerabilidad y sus correspondientes correcciones.
  4. *Casos Controlados ESPE SecLab:* Microservicios FastAPI y configuraciones de contenedores Docker diseñados para modelar fallas en arquitecturas distribuidas (BOLA, variables de entorno expuestas, puertos en `0.0.0.0`).
- **Composición del Dataset:**
  - Total de registros etiquetados: **620** (superando el umbral mínimo de 500).
  - Ejemplos no vulnerables / seguros: **220** (superando el umbral mínimo de 100).
  - Ejemplos vulnerables: **400**.
  - Lenguajes: Python (58.4%), JavaScript (34.2%), YAML/Dockerfile (7.4%).
- **Estrategia de Partición:** Con el fin de garantizar la validez científica y evitar la memorización por contigüidad (*Data Leakage*), el dataset fue particionado mediante **`GroupShuffleSplit` agrupando por `project_id`**:
  - *Train Set:* 429 registros (69.2%).
  - *Validation Set:* 93 registros (15.0%).
  - *Test Set:* 98 registros (15.8%).
  Se verificó matemáticamente que la intersección de proyectos entre las tres particiones es estrictamente vacía.

---

### 2.2 Fase 2: Explore (Análisis Exploratorio de Datos)
Durante la fase Explore se caracterizó la estructura de los datos para fundamentar el preprocesamiento:

1. **Balance de Clases:** La proporción de 64.5% vulnerables vs. 35.5% seguros otorga suficiente densidad a la clase benigna sin requerir sobremuestreo sintético agresivo (SMOTE).
2. **Cobertura por Estándar:**
   - *OWASP Top 10:2025:* A01 (Broken Access Control), A02 (Misconfiguration), A04 (Crypto Failures), A05 (Injection), A07 (Auth Failures), A10 (Exceptions).
   - *OWASP API Security 2023:* API1 (BOLA), API2 (Broken Auth), API3 (Mass Assignment), API7 (SSRF), API8 (Misconfiguration).
3. **Análisis de Complejidad y Longitud:** Se constató que los fragmentos de código seguros exhiben en promedio una mayor longitud de caracteres (mediana ~320 caracteres) respecto a los vulnerables (mediana ~210 caracteres), debido a la presencia de lógica defensiva (validación de pertenencia, esquemas, manejo de excepciones).

---

### 2.3 Fase 3: Modify (Preparación y Transformación de Datos)
La transformación de código fuente a vectores numéricos se estructuró mediante un `FeatureUnion` de Scikit-learn:

- **Normalización Léxica (`CodeNormalizer`):** Reemplaza cadenas literales por `STR_LIT` y números por `NUM_LIT`, preservando la sintaxis y nombres de funciones clave pero impidiendo que el clasificador sobreajuste sobre identificadores efímeros.
- **Rama A (Léxica):** `TfidfVectorizer` con n-gramas (1, 2), sublinear term frequency y un tope de 400 características léxicas discriminantes.
- **Rama B (Sintáctica / Estructural):** `SecuritySyntacticFeatureExtractor` que computa 16 variables numéricas continuas y booleanas:
  - Presencia de concatenación en sentencias SQL dinámicas.
  - Comprobaciones de autorización a nivel de objeto (`current_user.id`).
  - Invocación de intérpretes de comandos de sistema operativo (`shell=True`, `eval`, `exec`).
  - Primitivas criptográficas obsoletas (`md5`, `DES`).
  - Variables de entorno o secretos hardcodeados en código.
  - Fugas de trazas internas en excepciones (`traceback.format_exc`, `str(e)`).
  - Peticiones salientes con URLs arbitrarias (SSRF).
  - Deserialización de objetos no confiables (`pickle.loads`).
  - Configuraciones en Dockerfile/Compose (CORS `*`, puertos abiertos, falta de directiva `USER`).

El pipeline resultante se ajustó (`fit`) exclusivamente sobre el Train Set, garantizando cero contaminación sobre validación y prueba.

---

### 2.4 Fase 4: Model (Construcción y Comparación de Modelos)
Se adoptó una arquitectura de clasificación jerárquica en dos niveles:

1. **Nivel 1 (Filtro Binario):** Determina si el fragmento analizado presenta características anómalas/sospechosas ($y \in \{0, 1\}$).
2. **Nivel 2 (Clasificador Multietiqueta):** Determina simultáneamente las categorías aplicables de OWASP Web y OWASP API Security.

#### Comparativa Experimental en el Conjunto de Validación (93 registros)
| Tarea | Algoritmo | Accuracy / Hamming Loss | Precision | Recall | F1-Score / Macro-F1 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Binario** | Logistic Regression (L2, balanced) | 83.87% | 91.80% | 84.85% | 88.19% |
| **Binario** | **Random Forest (150 trees, balanced)** | **94.62%** | **92.96%** | **100.00%** | **96.35%** |
| **Multietiqueta** | **Logistic Regression (MultiOutput)** | **Hamming Loss: 0.0041** | **Micro: 98.7%** | **Micro: 96.4%** | **Macro-F1: 60.30%** |
| **Multietiqueta** | Random Forest (MultiOutput) | Hamming Loss: 0.0157 | Micro: 94.1% | Micro: 86.2% | Macro-F1: 56.27% |

**Justificación de Selección:**
- Para la detección binaria, **Random Forest** demostró una capacidad superior para capturar las interacciones sintácticas no lineales de la matriz combinada, logrando un recall perfecto (100%) y F1 de 96.35%.
- Para la clasificación multietiqueta en espacios de alta dimensionalidad con clases correlacionadas, **Regresión Logística (MultiOutputClassifier)** obtuvo la menor pérdida de Hamming (0.0041) y un F1 Macro superior (60.30%), evitando la fragmentación excesiva en categorías minoritarias.

---

### 2.5 Fase 5: Assess (Evaluación en Test Set Independiente)
Los modelos serializados fueron evaluados sobre el Test Set independiente de 98 registros (procedentes de proyectos nunca antes vistos por el modelo):

- **Métricas Binarias:**
  - *Accuracy:* **89.80%**
  - *Precision:* **88.64%**
  - *Recall:* **100.00%** (Cero falsos negativos críticos)
  - *F1-Score:* **93.98%**
  - *ROC-AUC:* **96.15%**
- **Métricas Multietiqueta:**
  - *Hamming Loss:* **0.0078**
  - *Micro F1-Score:* **96.60%**
  - *Macro F1-Score:* **67.21%**

#### Desempeño por Categoría en Test Set
- `A01:2025` (Broken Access Control): Prec: 1.00, Rec: 1.00, F1: 1.00 (Soporte: 32)
- `A02:2025` (Security Misconfiguration): Prec: 1.00, Rec: 1.00, F1: 1.00 (Soporte: 12)
- `A05:2025` (Injection): Prec: 0.58, Rec: 1.00, F1: 0.74 (Soporte: 14)
- `A07:2025` (Authentication Failures): Prec: 1.00, Rec: 1.00, F1: 1.00 (Soporte: 14)
- `A10:2025` (Exception Mishandling): Prec: 1.00, Rec: 1.00, F1: 1.00 (Soporte: 6)
- `API1:2023` (BOLA): Prec: 1.00, Rec: 1.00, F1: 1.00 (Soporte: 20)
- `API2:2023` (Broken Authentication): Prec: 1.00, Rec: 1.00, F1: 1.00 (Soporte: 14)
- `API7:2023` (SSRF): Prec: 1.00, Rec: 1.00, F1: 1.00 (Soporte: 12)
- `API8:2023` (Security Misconfiguration): Prec: 1.00, Rec: 1.00, F1: 1.00 (Soporte: 18)

#### Análisis de Falsos Positivos y Falsos Negativos
- **Falsos Negativos (FN = 0):** El modelo binario logró una sensibilidad exhaustiva del 100%, garantizando que ningún patrón vulnerable de prueba pasó desapercibido.
- **Falsos Positivos (FP = 10):** Se presentaron en funciones que concatenan rutas o sentencias para logging interno seguro sin interacción con usuarios externos. Esto valida el diseño defensivo de VULNMINER: clasificar como *"Requiere verificación"* en lugar de descartar la alerta.

---

## 3. Integración en la Herramienta CLI y Demostración Funcional

La herramienta CLI `vulnminer` se integró mediante Typer y Rich, operando de forma autónoma sin reentrenar:
- **Descubrimiento Automático (`ServiceDiscovery`):** Identifica microservicios por sus descriptores (`package.json`, `requirements.txt`, `pom.xml`, `Dockerfile`, `docker-compose.yml`).
- **Analizadores Sintácticos:** Extrae unidades de código y números de línea exactos para Python (`ast`), JavaScript/TypeScript y YAML/Dockerfiles.
- **Desacoplamiento Confianza vs. Severidad:** La confianza es la probabilidad calibrada $P \in [0, 1]$ del modelo supervisado; la severidad (Crítica, Alta, Media, Baja) se calcula determinísticamente a partir del impacto del vector CWE según el estándar CVSS simplificado.
- **Reportes:** Genera simultáneamente salida por consola con tablas coloreadas, archivo estructurado `analisis.json` e informe visual interactivo `analisis.html`.

---

## 4. Categorías No Evaluadas y Limitaciones

En estricta honestidad académica, las siguientes categorías fueron explícitamente declaradas como **No Evaluadas**:
- `A03:2025` (Software Supply Chain Failures): Requiere análisis dinámico SCA contra bases de datos en vivo de vulnerabilidades de dependencias (OSV/NVD).
- `API4:2023` (Unrestricted Resource Consumption): Requiere análisis de consumo en tiempo de ejecución, límites de tasa (*rate limiting*) y pruebas de carga.
- `API6:2023` (Sensitive Business Flows): Requiere contextualización semántica de la lógica del negocio.
- `API9:2023` (Improper Inventory Management): Requiere auditoría de tráfico real y cruce contra especificaciones OpenAPI registradas.

---

## 5. Conclusiones

1. La metodología SEMMA permitió guiar sistemáticamente el ciclo de vida de la minería de datos aplicada a ciberseguridad, asegurando trazabilidad desde el muestreo hasta la evaluación.
2. La arquitectura jerárquica (Random Forest binario + Logistic Regression multietiqueta) demostró ser altamente efectiva, superando las limitaciones de los analizadores basados puramente en firmas estáticas.
3. VULNMINER cumple con la totalidad de los 28 criterios de aceptación y requerimientos funcionales del Laboratorio 1 de Desarrollo de Software Seguro de la Universidad de las Fuerzas Armadas ESPE.
