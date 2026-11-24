"""
Módulo de sanitización y ocultación de información sensible para VULNMINER.
Enmascara secretos, contraseñas y claves en evidencias y reportes según la Sección 7 del requerimiento.
"""

import re

SECRET_PATTERNS = [
    re.compile(r'(password|secret|key|token|auth|pwd)\s*=\s*[\'"]([^\'"]+)[\'"]', re.IGNORECASE),
    re.compile(r'(password|secret|key|token|auth|pwd)\s*:\s*[\'"]?([^\s\'"]+)[\'"]?', re.IGNORECASE),
    re.compile(r'(Bearer\s+)([A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.?[A-Za-z0-9\-_=]*)', re.IGNORECASE)
]

def mask_sensitive_data(text: str) -> str:
    """
    Enmascara credenciales y valores sensibles dejando visibles solo los primeros y últimos 2 caracteres.
    Ejemplo: 'super_secret_123' -> 'su************23'
    """
    if not text or not isinstance(text, str):
        return text

    sanitized = text
    for pattern in SECRET_PATTERNS:
        def repl(match):
            val = match.group(2)
            if len(val) <= 4:
                masked = "****"
            else:
                masked = val[:2] + ("*" * (len(val) - 4)) + val[-2:]
            return match.group(0).replace(val, masked)
        
        try:
            sanitized = pattern.sub(repl, sanitized)
        except Exception:
            pass

    return sanitized
