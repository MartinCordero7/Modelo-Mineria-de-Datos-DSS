from pathlib import Path

from vulnminer.analyzers.base import CodeFindingUnit
from vulnminer.ci.comparison import compare, finding_dict


def unit(name, snippet, line=1, path="app.py"):
    finding = CodeFindingUnit("accounts", Path(path), line, line, snippet, "python", f"Función {name}")
    finding.display_path = path
    finding.category_scores = {"A05:2025": 0.6}
    return finding


def test_compare_distinguishes_shift_renames_modified_new_and_resolved():
    same = unit("same", "same()", path="old name.py")
    moved = unit("same", "same()", line=7, path="new name.py")
    changed = unit("changed", "before()")
    edited = unit("changed", "after()", line=8)
    gone = unit("gone", "gone()", path="deleted.py")
    added = unit("added", "added()", path="other.py")
    states, resolved, ambiguous = compare([same, changed, gone], [moved, edited, added],
                                          {"new name.py": "old name.py"}, complete=True)
    assert states == {moved: ("preexisting", same), edited: ("modified", changed), added: ("new", None)}
    assert resolved == [gone]
    assert ambiguous == []
    shifted = unit("same", "same()", line=9, path="old name.py")
    assert finding_dict(same, "new", relation="direct")["fingerprint"] == finding_dict(
        shifted, "preexisting", relation="context")["fingerprint"]


def test_compare_does_not_guess_when_matching_is_ambiguous_or_incomplete():
    old = [unit("same", "a()"), unit("same", "b()", line=2)]
    new = unit("same", "c()")
    for complete in (True, False):
        assert compare(old, [new], {}, complete=complete) == ({new: ("unknown", None)}, [], old)
