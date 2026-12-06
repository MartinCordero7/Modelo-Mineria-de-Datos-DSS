# Validación sobre proyectos externos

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
