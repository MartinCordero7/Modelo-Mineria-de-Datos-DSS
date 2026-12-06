"""Carga y evaluación de políticas de CI independientes de la inferencia."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

import yaml
from yaml.tokens import AliasToken, AnchorToken


SEVERITIES = {
    "Crítica": "critical", "Alta": "high", "Media": "medium", "Baja": "low",
    "Informativa": "informational",
}
ACTIONS = {
    "pending_review": {"by_severity", "block"},
    "uncategorized": {"warn", "block"},
    "analysis_errors": {"warn", "error"},
    "unsupported_files": {"warn", "error"},
    "incomplete_analysis": {"warn", "error"},
}
SEVERITY_KEYS = ("blocking_severities", "preexisting_blocking_severities")
MAX_POLICY_SIZE = 16 * 1024


class PolicyError(ValueError):
    """No se puede aplicar una política de seguridad."""


class StrictLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if type(key) is not str or key in mapping:
                raise PolicyError("La política contiene claves no textuales o duplicadas")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


@dataclass(frozen=True)
class Policy:
    sha256: str
    version: int
    blocking_severities: frozenset[str]
    pending_review: str
    uncategorized: str
    analysis_errors: str
    unsupported_files: str
    incomplete_analysis: str
    preexisting_blocking_severities: frozenset[str]

    def reasons(self, finding):
        severity = SEVERITIES.get(finding["severity"])
        if severity is None:
            raise PolicyError("La inferencia devolvió una severidad desconocida")
        reasons = []
        if severity in self.blocking_severities:
            reasons.append(f"blocking_severity:{severity}")
        if self.pending_review == "block" and finding["verification_status"] == "Pendiente de revisión":
            reasons.append("pending_review")
        if self.uncategorized == "block" and not finding["category_scores"]:
            reasons.append("uncategorized_finding")
        if finding["change_status"] == "preexisting" and severity in self.preexisting_blocking_severities:
            reasons.append(f"preexisting_severity:{severity}")
        return reasons

    def to_dict(self):
        return {"version": self.version, "sha256": self.sha256,
                **{key: getattr(self, key) for key in ACTIONS},
                **{key: sorted(getattr(self, key)) for key in SEVERITY_KEYS}}


def load_policy(path):
    if path is None:
        raise PolicyError("Indique una política confiable con --policy")
    path = Path(path)
    try:
        if not path.is_file():
            raise PolicyError("La política debe ser un archivo regular accesible")
        with path.open("rb") as stream:
            content = stream.read(MAX_POLICY_SIZE + 1)
    except OSError as exc:
        raise PolicyError("No se pudo leer el archivo de política") from exc
    if not content or len(content) > MAX_POLICY_SIZE:
        raise PolicyError("Tamaño de política inválido")
    try:
        source = content.decode("utf-8-sig")
        if any(isinstance(token, (AliasToken, AnchorToken)) for token in yaml.scan(source)):
            raise PolicyError("La política no admite anclas ni alias YAML")
        document = yaml.load(source, Loader=StrictLoader)
    except (UnicodeError, yaml.YAMLError, RecursionError) as exc:
        raise PolicyError("No se pudo interpretar el YAML de la política") from exc
    if type(document) is not dict or document.keys() != {"version", *SEVERITY_KEYS, *ACTIONS}:
        raise PolicyError("La política debe declarar todas y solo las claves del esquema")
    if type(document["version"]) is not int or document["version"] != 1:
        raise PolicyError("Versión de política inválida")
    for key, choices in ACTIONS.items():
        if type(document[key]) is not str or document[key] not in choices:
            raise PolicyError(f"Valor inválido para {key}")
    for key in SEVERITY_KEYS:
        values = document[key]
        if (type(values) is not list or any(type(value) is not str or value not in SEVERITIES.values()
                                           for value in values) or len(values) != len(set(values))):
            raise PolicyError(f"Lista de severidades inválida para {key}")
        document[key] = frozenset(values)
    return Policy(sha256(content).hexdigest(), **document)
