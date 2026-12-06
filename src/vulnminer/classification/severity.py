"""Estimación de impacto técnico y recomendaciones de revisión."""

RECOMMENDATIONS = {
    "A01:2025": "Compruebe la autorización para cada objeto y operación en el servidor.",
    "A02:2025": "Compare la configuración con la política de producción y reduzca las exposiciones.",
    "A03:2025": "Verifique inventario, versiones, integridad y procedencia de dependencias.",
    "A04:2025": "Utilice primitivas criptográficas adecuadas al propósito y revise la gestión de claves.",
    "A05:2025": "Separe datos e instrucciones mediante parámetros y API de propósito específico.",
    "A06:2025": "Revise los límites de confianza y los controles con un modelo de amenazas.",
    "A07:2025": "Revise la autenticación y traslade las credenciales a un gestor de secretos.",
    "A08:2025": "Verifique integridad y procedencia antes de procesar datos o artefactos externos.",
    "A09:2025": "Revise registros y alertas para eventos relevantes y elimine datos sensibles del registro.",
    "A10:2025": "Devuelva mensajes de error genéricos y registre diagnósticos en un destino protegido.",
    "API1:2023": "Valide el derecho de acceso al objeto solicitado utilizando la identidad autenticada.",
    "API2:2023": "Revise los requisitos de autenticación y la validación de identidad, firma y expiración.",
    "API3:2023": "Aplique listas explícitas de propiedades de entrada y salida según el rol.",
    "API4:2023": "Aplique cuotas, límites de tamaño y tiempos máximos según la operación.",
    "API5:2023": "Compruebe permisos para cada operación administrativa o sensible.",
    "API6:2023": "Documente el flujo y aplique restricciones específicas a su uso automatizado.",
    "API7:2023": "Valide y limite los destinos de las conexiones salientes según la política de red.",
    "API8:2023": "Revise CORS, exposición de interfaces y configuración de diagnóstico en producción.",
    "API9:2023": "Mantenga un inventario de rutas, hosts, entornos y versiones activas.",
    "API10:2023": "Valide las respuestas externas y aplique límites y tiempos máximos.",
}

IMPACTS = {
    "CWE-89": ("Alta", "Una consulta que incorpore datos no confiables podría afectar la confidencialidad o integridad de la base de datos."),
    "CWE-798": ("Alta", "Si la credencial se usa en producción, su exposición podría permitir acceso no autorizado."),
    "CWE-489": ("Media", "Activar depuración en producción podría exponer diagnósticos internos."),
    "CWE-942": ("Media", "El efecto de la política CORS depende de la exposición del recurso y de su autenticación."),
    "CWE-250": ("Media", "Un contexto privilegiado puede ampliar el impacto de un fallo en el contenedor."),
}


def calculate_severity_and_status(owasp_web=None, owasp_api=None, cwe_id=None, has_strong_evidence=False):
    recommendation = RECOMMENDATIONS.get(owasp_api or owasp_web,
        "Revise el flujo de datos y la configuración efectiva antes de clasificar el fragmento.")
    severity, reason = IMPACTS.get(cwe_id, (
        "Informativa", "La exposición y el impacto requieren revisión del contexto de ejecución.",
    ))
    status = "Requiere verificación" if has_strong_evidence else "Pendiente de revisión"
    return severity, reason, recommendation, status
