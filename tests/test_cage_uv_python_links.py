"""The cage finds a uv-managed interpreter: the symlinks on the way to it are bound (only those that resolve into
what is bound anyway), so ``venv/bin/python -> ~/.local/share/uv/python/cpython-3.13-<arch>/bin/python3.13``
(a link to a directory link) does not end in "No such file" inside the cage."""
import sys

from blackwall import cage


def _uv_layout(tmp_path):
    real = tmp_path / "home" / ".local/share/uv/python/cpython-3.13.18-linux"
    (real / "bin").mkdir(parents=True)
    (real / "bin/python3.13").write_text("")
    short = real.parent / "cpython-3.13-linux"
    short.symlink_to(real.name)                                   # a directory link, as uv makes it
    venv = tmp_path / "work/venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin/python").symlink_to(short / "bin/python3.13")
    return real, short, venv


def test_the_way_names_every_link(tmp_path):
    real, short, venv = _uv_layout(tmp_path)
    assert cage._way(str(venv / "bin/python"))[1] == [str(venv / "bin/python"), str(short)]
    assert cage._way(str(real / "bin/python3.13")) == (str(real / "bin/python3.13"), [])


def test_tool_paths_bind_the_directory_link_only_when_it_leads_into_a_bound_install(tmp_path, monkeypatch):
    real, short, venv = _uv_layout(tmp_path)
    monkeypatch.setattr(sys, "executable", str(venv / "bin/python"))
    monkeypatch.setattr(sys, "prefix", str(venv))
    monkeypatch.setattr(sys, "base_prefix", str(real))
    out = cage._tool_paths([], [], home=tmp_path / "home", sensitive=[])
    assert str(short) in out                                      # the link, under its own path
    assert str(real) in out and str(venv) in out
    assert str(tmp_path / "home") not in out and str(real.parent) not in out   # nothing wider


def test_a_link_out_of_the_bound_tree_is_not_bound(tmp_path, monkeypatch):
    real, short, venv = _uv_layout(tmp_path)
    other = tmp_path / "home/secret"
    other.mkdir()
    short.unlink()
    short.symlink_to(other)                                       # the chain now leads somewhere unbound
    monkeypatch.setattr(sys, "executable", str(venv / "bin/python"))
    monkeypatch.setattr(sys, "prefix", str(venv))
    monkeypatch.setattr(sys, "base_prefix", str(real))
    out = cage._tool_paths([], [], home=tmp_path / "home", sensitive=[])
    assert str(short) not in out and str(other) not in out
