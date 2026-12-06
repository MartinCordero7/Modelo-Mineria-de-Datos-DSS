import os
import subprocess

import pytest

from vulnminer.ci.git import GitError, GitRepository, validate_path


def git(root, *args):
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    return subprocess.check_output(["git", "-C", str(root), *args], env=env).decode().strip()


def commit(root, message):
    git(root, "add", "--all")
    git(root, "commit", "-qm", message)
    return git(root, "rev-parse", "HEAD")


@pytest.fixture
def repository(tmp_path):
    root = tmp_path / "external project"
    root.mkdir()
    git(root, "init", "-q")
    git(root, "config", "user.name", "Test")
    git(root, "config", "user.email", "test@example.invalid")
    git(root, "config", "core.autocrlf", "false")
    return root


def test_git_diff_uses_merge_base_and_reports_change_types(repository, tmp_path):
    (repository / "old name.py").write_text("original = 1\n")
    (repository / "removed.py").write_text("removed = 1\n")
    (repository / "app.py").write_text("original = 2\n")
    common = commit(repository, "common")
    (repository / "base_only.py").write_text("base_only = True\n")
    base = commit(repository, "base")
    git(repository, "checkout", "--detach", common)
    (repository / "old name.py").rename(repository / "new name.py")
    (repository / "removed.py").unlink()
    (repository / "app.py").write_bytes(b"original = 3\n")
    (repository / "package.json").write_text("{}\n")
    (repository / "compose.yaml").write_text("services: {}\n")
    (repository / "image.bin").write_bytes(b"\0binary")
    head = commit(repository, "head")
    repo = GitRepository(repository)
    assert repo.merge_base(repo.commit(base), repo.commit(head)) == common
    changes = {change.path: change for change in repo.changes(common, head)}
    assert {name: change.status for name, change in changes.items()} == {
        "new name.py": "renamed", "removed.py": "deleted", "app.py": "modified",
        "package.json": "added", "compose.yaml": "added", "image.bin": "added",
    }
    assert changes["new name.py"].previous_path == "old name.py"
    assert changes["package.json"].kind == "dependency"
    assert changes["compose.yaml"].kind == "configuration"
    git(repository, "checkout", "--detach", base)
    (repository / "app.py").write_text("dirty = True\n")
    (repository / "untracked.py").write_text("untracked = True\n")
    out = tmp_path / "snapshot"
    assert "image.bin" in repo.snapshot(head, out, changes).unsupported
    assert (out / "app.py").read_bytes() == b"original = 3\n"
    assert not (out / "untracked.py").exists()


def test_git_validation_and_empty_diff(repository, tmp_path):
    (repository / "README.md").write_text("sample\n")
    head = commit(repository, "initial")
    repo = GitRepository(repository)
    assert repo.commit(head) == head
    assert repo.merge_base(head, head) == head
    assert repo.changes(head, head) == []
    for invalid in ("HEAD", "--help", "f" * 40):
        with pytest.raises(GitError):
            repo.commit(invalid)
    with pytest.raises(GitError):
        GitRepository(tmp_path)


def test_git_rejects_shallow_history_and_unsafe_paths(repository, tmp_path):
    (repository / "app.py").write_text("value = 1\n")
    commit(repository, "initial")
    (repository / "app.py").write_text("value = 2\n")
    commit(repository, "second")
    shallow = tmp_path / "shallow"
    git(tmp_path, "clone", "--quiet", "--depth=1", repository.as_uri(), str(shallow))
    with pytest.raises(GitError, match="superficial"):
        GitRepository(shallow)
    for unsafe in (b"../external.py", b"/absolute.py", b"foo\\bar.py", b"folder/.git/config"):
        with pytest.raises(GitError):
            validate_path(unsafe)


def test_snapshot_excludes_git_symlink_without_opening_target(repository, tmp_path):
    (repository / "target.txt").write_text("../external.py")
    oid = git(repository, "hash-object", "-w", "target.txt")
    git(repository, "update-index", "--add", "--cacheinfo", "120000", oid, "link.py")
    git(repository, "commit", "-qm", "symlink")
    head = git(repository, "rev-parse", "HEAD")
    destination = tmp_path / "snapshot"
    snapshot = GitRepository(repository).snapshot(head, destination, {"link.py"})
    assert snapshot.excluded == {"link.py": "symbolic_link"}
    assert not list(destination.iterdir())
