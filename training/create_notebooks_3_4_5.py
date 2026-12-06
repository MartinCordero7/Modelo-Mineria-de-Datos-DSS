"""Regenera los cuadernos Modify, Model y Assess."""

import argparse
from collections.abc import Sequence
from pathlib import Path
import sys

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from training.create_notebooks import write_notebooks

PHASES = ("03_modify", "04_model", "05_assess")


def create_03_modify(*, execute: bool = True) -> None:
    write_notebooks(execute=execute, names=("03_modify",))


def create_04_model(*, execute: bool = True) -> None:
    write_notebooks(execute=execute, names=("04_model",))


def create_05_assess(*, execute: bool = True) -> None:
    write_notebooks(execute=execute, names=("05_assess",))


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--execute", action=argparse.BooleanOptionalAction, default=True,
        help="Ejecuta las celdas y guarda sus salidas. Use --no-execute para generar solo las plantillas.",
    )
    args = parser.parse_args(argv)
    try:
        write_notebooks(execute=args.execute, names=PHASES)
    except (FileNotFoundError, ValueError) as exc:
        parser.exit(1, f"Error al generar los cuadernos: {exc}\n")


if __name__ == "__main__":
    main()
