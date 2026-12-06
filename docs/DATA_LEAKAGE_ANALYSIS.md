# Independencia de las particiones

## Reservas del candidato 2.0.2

El ajuste usa las 515 filas de entrenamiento 2.0.1 y cuatro pliegues agrupados. Cada preprocesador se ajusta dentro de su pliegue y el contraste usa solo pares completos del ajuste. La validación de 97 filas sirve como comprobación de desarrollo. Las pruebas históricas de 61 y 94 filas se utilizaron únicamente como exclusiones de aislamiento.

La primera reserva contiene dos pares JavaScript de `val` de JsVul que la regla de idioma de 2.0.1 había omitido. Al constatar su tamaño se amplió la evaluación mediante un lote adicional de 77 pares de `train` de JsVul igualmente omitidos. Se aplicó el mismo candidato congelado. El registro complementario conserva el vínculo al mismo hash y la decisión de promoción.

Ambas reservas excluyen componentes conectados por similitud, ID, hash exacto, firma estructural, grupo, par, proyecto y alias de avisos respecto de los corpus históricos. La reserva complementaria aplica esos mismos controles frente a la primera. Todas las intersecciones reportadas fueron cero. El corpus de 706 filas y el grupo de 353 permanecen intactos. [Primera reserva](../data/metadata/model_assessment_v2_0_2.json) · [Reserva complementaria](../data/metadata/model_supplemental_v2_0_2.json).

## Verificación incremental 2.0.1

Se reprodujo el componente máximo de 353 registros del corpus base. Los enlaces exactos, las firmas estructurales, los repositorios, los pares y los avisos por sí solos dan un componente máximo de 156. Al incorporar las aristas de similitud aproximada, el máximo llega a 353. Exigir además coincidencia ordenada de tokens en las aristas largas mantuvo el máximo de 353 y los 75 grupos. Ese diagnóstico confirma el efecto del cierre transitivo. Se conservó el grupo y se añadió ponderación por grupo solo como alternativa de entrenamiento.

La nueva preparación conserva los grupos anteriores y agrupa también los alias CVE y GHSA compartidos. Las 61 filas de la prueba 2.0.0 se apartaron. La prueba 2.0.1 solo incluye pares de la partición cronológica de prueba de JsVul cuyos proyectos y grupos quedaron fuera de desarrollo. Las variantes y los umbrales se eligieron con entrenamiento y validación. El modelo 2.0.0 congelado se aplicó después a la misma prueba nueva para comparar sin cambiar la población evaluada.

| Partición | Filas | Negativos | Grupos |
| --- | ---: | ---: | ---: |
| train | 515 | 172 | 76 |
| val | 97 | 46 | 38 |
| test | 94 | 47 | 31 |

Se verificó intersección cero por ID, código, firma estructural, grupo, par, repositorio y aviso. El corpus retiene 145 grupos. La proporción de validación se buscó solo en desarrollo. La cantidad de prueba resulta de los pares elegibles del corte cronológico y de los controles de aislamiento. [Auditoría activa](../data/metadata/sample_extended_audit.json) · [Prueba histórica](../data/metadata/assessment_v2_0_0.json).

## Protocolo base 2.0.0

En la línea base, 72 de las 205 filas de prueba coincidían exactamente con entrenamiento y 197 compartían su firma estructural según el método de auditoría. El F1 histórico de 1,00 no es directamente comparable con el nuevo experimento. [Auditoría inicial](AUDITORIA_INICIAL.md).

## Limpieza y agrupamiento

1. Se valida el ID, el fragmento, el lenguaje y la consistencia de las etiquetas. Se normalizan saltos de línea y se ponen en cuarentena las filas con el mismo texto y etiquetas incompatibles.
2. Se usa SHA-256 del texto para identificar copias exactas. Una firma de tokens conserva operadores y palabras reservadas y generaliza identificadores y literales. Una firma repetida con las mismas etiquetas conserva un representante. Una corrección con etiqueta diferente se conserva en el grupo.
3. Los componentes conexos unen firmas y fragmentos muy similares. Para secuencias cortas se usa coincidencia de secuencias bidireccional con umbral 0,85. Para las largas se usa Jaccard de trigramas con umbral 0,80 entre longitudes comparables. Se unen los pares públicos, avisos CVE y repositorios reales completos. JavaScript y TypeScript se comparan como lenguajes relacionados.
4. Con semilla 42, se buscan asignaciones completas de grupos aproximando la proporción 70/15/15, el balance por clase y la distribución por fuente. Las etiquetas OWASP no intervienen en esa asignación.
5. Los transformadores, pesos y estimadores se ajustan con entrenamiento. Validación elige la variante y los umbrales. La prueba se usa para las métricas finales con decisiones fijadas.

Se procesaron 1.486 filas candidatas después del filtro de importación. Se pusieron en cuarentena 7 por conflicto de etiqueta exacta y se retiraron 466 copias exactas y 491 estructurales. Quedaron 522 filas y 75 grupos. El mayor componente contiene 353 filas porque conserva relaciones transitivas entre proyectos y fragmentos. Por eso se prioriza la independencia de grupos sobre porcentajes exactos.

| Partición | Filas | Negativos | Grupos | Porcentaje |
| --- | ---: | ---: | ---: | ---: |
| Entrenamiento | 408 | 112 | 39 | 78,2 % |
| Validación | 53 | 23 | 17 | 10,2 % |
| Prueba | 61 | 23 | 19 | 11,7 % |

Para cada combinación de particiones se midió intersección cero por ID, hash de código, firma estructural, grupo, par, repositorio real y aviso CVE. Los controles comparten el origen VULNMINER y se separan por grupo de fragmentos, pues sus IDs históricos no representan proyectos distintos. Las coincidencias detectadas por la heurística permiten reproducir el aislamiento, con sensibilidad limitada a otras formas de equivalencia semántica. [Auditoría reproducible](../data/metadata/sample_extended_audit.json) · [Pruebas de partición](../tests/test_dataset.py).

El corpus exacto usado por el modelo tiene SHA-256 `dc4628d7e72fc7fdbb817536f7f6e8bb456e39ed6c927278edaf6bcdadfa5a73`. El manifiesto de entrenamiento conserva las huellas de cada partición y de los dos artefactos. Una repetición con las mismas versiones produjo hashes idénticos para ambos modelos y las mismas métricas de prueba. [Metadatos publicados](../src/vulnminer/resources/model_metadata.json).
