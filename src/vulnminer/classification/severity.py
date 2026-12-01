"""
Motor de evaluación independiente de severidad, recomendaciones y estado de verificación.
Diferencia explícitamente la probabilidad/confianza del modelo de Machine Learning
del impacto técnico y criticidad arquitectónica del fallo de seguridad.
"""

from typing import Tuple

SEVERITY_CRITERIA = {
    # Impacto Catastrófico / Crítico: Ejecución remota de código, inyección SQL en BD, deserialización arbitraria
    "CRITICAL": {
        "categories": {"A05:2025", "A08:2025"},
        "cwes": {"CWE-89", "CWE-78", "CWE-95", "CWE-502"},
        "level": "Crítica",
        "justification": "Permite ejecución remota de código (RCE) o compromiso total de la base de datos sin restricciones de integridad."
    },
    # Impacto Alto: Elusión de autorización a nivel de objeto, SSRF hacia red interna, bypass de autenticación
    "HIGH": {
        "categories": {"A01:2025", "A07:2025", "API1:2023", "API2:2023", "API7:2023", "API5:2023"},
        "cwes": {"CWE-639", "CWE-287", "CWE-918", "CWE-22", "CWE-798"},
        "level": "Alta",
        "justification": "Permite acceso directo a recursos de otros usuarios (BOLA), suplantación de identidad o pivoteo interno mediante SSRF."
    },
    # Impacto Medio: Configuraciones inseguras, criptografía obsoleta, asignación masiva de propiedades
    "MEDIUM": {
        "categories": {"A02:2025", "A04:2025", "API3:2023", "API8:2023"},
        "cwes": {"CWE-16", "CWE-942", "CWE-327", "CWE-328", "CWE-915", "CWE-1004"},
        "level": "Media",
        "justification": "Debilita la postura criptográfica o defensiva del servicio o permite manipulación no autorizada de atributos de objetos."
    },
    # Impacto Bajo: Divulgación de información técnica en errores/excepciones
    "LOW": {
        "categories": {"A10:2025"},
        "cwes": {"CWE-209", "CWE-703"},
        "level": "Baja",
        "justification": "Expone detalles de implementación o trazas de excepción que facilitan el reconocimiento a un atacante."
    }
}

RECOMMENDATIONS = {
    "A01:2025": "Implemente validaciones de pertenencia de objeto vinculadas al token del usuario autenticado y verifique que las rutas canónicas no permitan escape de directorio (path traversal).",
    "A02:2025": "Restrinja orígenes permitidos en CORS, desactive el modo de depuración en entornos productivos y restrinja los puertos de bases de datos a localhost (127.0.0.1).",
    "A04:2025": "Migre algoritmos obsoletos (MD5, DES, SHA1) a primitivas estándar modernas como Argon2id, PBKDF2 con HMAC-SHA256 o AES-256-GCM. No almacene secretos en código fuente.",
    "A05:2025": "Utilice consultas preparadas y parametrizadas con ORMs seguros. Evite invocar intérpretes del sistema operativo (shell=True, eval, exec) con entradas suministradas por usuarios.",
    "A07:2025": "Proteja todas las rutas con middleware de validación criptográfica de tokens JWT. Emplee algoritmos asimétricos (RS256/ES256) y gestione secretos mediante variables de entorno en vault.",
    "A08:2025": "Nunca deserialice flujos de datos no confiables mediante pickle.loads o constructores inseguros. Emplee formatos puramente declarativos como JSON.",
    "A10:2025": "Capture excepciones de forma genérica para la respuesta HTTP asignando un identificador de incidente correlacionado (UUID), registrando la traza detallada únicamente en los logs internos.",
    "API1:2023": "Compruebe rigurosamente la autorización a nivel de objeto (BOLA) asegurando que el identificador en la URI pertenezca al usuario actualmente autenticado en la consulta a la base de datos.",
    "API2:2023": "Exija autenticación obligatoria en todos los endpoints de microservicios expuestos a través del API Gateway y asegure la verificación de expiración y firma de tokens.",
    "API3:2023": "Defina Data Transfer Objects (DTO) y listas blancas estrictas para deserialización de cargas útiles, evitando la asignación masiva de campos privilegiados (ej. isAdmin, role, balance).",
    "API5:2023": "Establezca controles de acceso basados en roles (RBAC) o atributos (ABAC) antes de ejecutar funciones administrativas o destructivas en la API.",
    "API7:2023": "Valide y restrinja mediante lista blanca las URLs de destino para peticiones remotas (SSRF) e impida el acceso a rangos de red privada (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.1).",
    "API8:2023": "Endurezca la configuración de la API: restrinja CORS a orígenes explícitos, desactive modos de depuración y trazas en respuestas, no exponga puertos internos y deshabilite Swagger/OpenAPI y endpoints de diagnóstico en producción."
}

CWE_RECOMMENDATIONS = {
    "CWE-798": "Elimine credenciales del código y de los Dockerfile; inyéctelas en tiempo de ejecución mediante un gestor de secretos (Vault, Docker secrets) y rote las ya expuestas.",
    "CWE-942": "Sustituya el comodín '*' de CORS por una lista blanca de orígenes confiables y no combine credentials=true con orígenes abiertos.",
    "CWE-16": "Corrija la configuración insegura: ejecute el contenedor con un usuario no root (USER), no publique puertos de bases de datos en 0.0.0.0 y desactive el modo depuración.",
}

def calculate_severity_and_status(
    confidence: float,
    owasp_web: str = None,
    owasp_api: str = None,
    cwe_id: str = None,
    has_strong_evidence: bool = False
) -> Tuple[str, str, str, str]:
    """
    Determina:
    (severidad, justificacion_severidad, recomendacion, estado_verificacion)
    """
    # 1. Determinar severidad según categorías y CWEs involucrados
    cats = {owasp_web, owasp_api}
    severity = "Informativa"
    justification = "Patrón identificado con bajo impacto directo o valor analítico complementario."

    for level_key in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        crit = SEVERITY_CRITERIA[level_key]
        if cats.intersection(crit["categories"]) or (cwe_id and cwe_id in crit["cwes"]):
            severity = crit["level"]
            justification = crit["justification"]
            break

    # 2. Recomendación
    rec = "Revise el fragmento de código siguiendo las guías de desarrollo seguro de OWASP."
    if cwe_id and cwe_id in CWE_RECOMMENDATIONS:
        rec = CWE_RECOMMENDATIONS[cwe_id]
    elif owasp_api and owasp_api in RECOMMENDATIONS:
        rec = RECOMMENDATIONS[owasp_api]
    elif owasp_web and owasp_web in RECOMMENDATIONS:
        rec = RECOMMENDATIONS[owasp_web]

    # 3. Estado de Verificación
    # Un modelo no confirma al 100% una vulnerabilidad por sí solo
    if confidence >= 0.85 and has_strong_evidence:
        status = "Requiere verificación (Alta probabilidad)"
    elif confidence >= 0.60:
        status = "Requiere verificación"
    else:
        status = "Pendiente de revisión"

    return severity, justification, rec, status
