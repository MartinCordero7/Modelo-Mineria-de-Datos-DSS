"""Selecciona archivos directos y el contexto que se analizará en ambos árboles."""

import re
from dataclasses import dataclass
from pathlib import PurePosixPath

from vulnminer.analysis import extract
from vulnminer.ci.git import path_kind
from vulnminer.discovery.service_detector import file_language


SECURITY_PATH = re.compile(
    r"auth|guard|middleware|decorator|gateway|interceptor|permission|policy|security|"
    r"token|session|route|shared|common|config", re.I
)
DOCUMENTATION = {".md", ".rst", ".adoc"}


def service_paths(discovery, services):
    return {PurePosixPath(service.path.relative_to(discovery.root_path).as_posix()): service for service in services}


def _owner(path, services):
    return next((parent for parent in PurePosixPath(path).parents if parent in services), PurePosixPath("."))


def choose_scope(changes, head_services, base_services, mode):
    if mode == "full":
        return None, "requested_full"
    selected = set()
    for change in changes:
        if (change.kind == "other" and PurePosixPath(change.path).suffix.lower() in DOCUMENTATION
                and (not change.previous_path or PurePosixPath(change.previous_path).suffix.lower() in DOCUMENTATION)):
            continue
        if (change.status in {"deleted", "renamed", "type_changed"}
                or change.kind != "source" or not file_language(PurePosixPath(change.path))
                or SECURITY_PATH.search(change.path)):
            return None, "cross_component_or_uncertain_change"
        owners = {_owner(change.path, head_services), _owner(change.path, base_services)}
        if PurePosixPath(".") in owners or len(owners) != 1:
            return None, "root_or_changed_service"
        selected.update(owners)
    return selected, "affected_services" if selected else "no_relevant_changes"


@dataclass
class SnapshotAnalysis:
    services: list
    analyzed_services: list
    direct: list
    context: list
    excluded: list
    unsupported: list
    errors: list
    missing: list
    units: list


def analyze_snapshot(discovery, services, snapshot, selected, direct_paths):
    def in_scope(path):
        return selected is None or _owner(path, services) in selected

    active = [service for path, service in services.items() if selected is None or path in selected]
    required = {path for path in snapshot.supported if in_scope(path) or path in direct_paths}
    required.difference_update(path for path, reason in snapshot.excluded.items()
                               if reason == "default_exclusion" and path not in direct_paths)
    units, analyzed = extract(discovery, active)
    analyzed_set = set(analyzed)
    errors = [{"path": item["file"], "reason": item["reason"]} for item in discovery.errors]
    missing = required - analyzed_set - {item["path"] for item in errors}
    excluded = [
        {"path": path, "reason": reason} for path, reason in sorted(snapshot.excluded.items())
        if in_scope(path) or path in direct_paths
    ]
    excluded.extend({"path": item["file"], "reason": item["reason"]} for item in discovery.omitted)
    unsupported = [
        {"path": path, "reason": reason} for path, reason in sorted(snapshot.unsupported.items())
        if in_scope(path) or path in direct_paths
    ]
    return SnapshotAnalysis(
        [service.to_dict() for service in services.values()],
        [path.as_posix() for path, service in services.items() if service in active and service.files],
        sorted(analyzed_set & direct_paths), sorted(analyzed_set - direct_paths),
        excluded, unsupported, errors, sorted(missing), units,
    )
