"""Third bug hunt, the review after the merge: what the fixes themselves broke."""
import time

import pytest

from blackwall import approvalview, cli, db, launch
from blackwall.agentpolicy import masking


@pytest.mark.parametrize("body", [
    '<?xml version="1.0"?><r a=""><u>bob</u><password>SECRET</password><token>YWJj=</token></r>',      # "=" in a later element
    '<s:Envelope xmlns:s="http://x/"><s:Body><password>SECRET</password><t>a=b</t></s:Body></s:Envelope>',
    '<r a="1" password="two\nSECRET" b="2"/>',
    '{ login(user: "", password: ":SECRET") { t } }',
    '{ login(user: "pass:", password: ";SECRET") { t } }',
    '<r a="pass: " password="SECRET" b=""/>',
    '{"a": "pass:", "pwd": ["SECRET"], "z": ""',                                                      # (cut off)
])
def test_a_password_after_other_quotes_is_masked(body):
    out, names = masking.mask_passwords(body)
    assert "SECRET" not in out and names
    assert masking.mask_passwords(out)[0] == out


@pytest.mark.parametrize("body,shown", [
    ('{ login(password: "x", role: "ADMIN", note: ":b") { t } }', 'role: "ADMIN", note: ":b") { t } }'),
    ('<r><password>x</password><role>ADMIN</role><t>a=b</t></r>', "<role>ADMIN</role><t>a=b</t></r>"),
])
def test_what_follows_a_password_stays_readable(body, shown):
    assert masking.mask_passwords(body)[0].endswith(shown)


@pytest.mark.parametrize("piece", ['pass:"', "pass:'pass:[", '"" pass:"x', 'a"b=', '<password pass="'])
def test_masking_time_stays_linear(piece):
    text, best = piece * (120_000 // len(piece)), 9.0
    for _ in range(3):
        begin = time.process_time()
        masking.mask_passwords(text)
        best = min(best, time.process_time() - begin)
    assert best < 1.5


def _shown(ctype, body):
    fact = {"raw": ("http://t.test/", [("Content-Type", ctype)], body.encode()), "method": "POST", "connect": None,
            "unsafe": True, "why": []}
    return approvalview._request(fact, 1, 100_000)[0]["body"]["text"]


def _part(name, value):
    return f'--b\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'


def test_an_approval_shows_the_part_after_a_password_that_looks_like_a_header():
    body = _part("password", '\r\nform-data; name="password"') + _part("role", "ADMIN") + "--b--\r\n"
    assert "ADMIN" in _shown("multipart/form-data; boundary=b", body)
    shown = _shown("multipart/form-data; boundary=b", _part("password", "SECRET") + _part("role", "ADMIN") + "--b--\r\n")
    assert "SECRET" not in shown and "ADMIN" in shown


def test_an_approval_shows_the_form_field_after_a_header_like_line():
    shown = _shown("application/x-www-form-urlencoded", "a=\ncookie: sid=SECRET&role=ADMIN")
    assert "SECRET" not in shown and "role=ADMIN" in shown


def test_a_start_makes_the_folder_of_a_new_database(monkeypatch, tmp_path):
    path = tmp_path / "new" / "x.db"
    monkeypatch.setattr(db, "DB_PATH", path)
    monkeypatch.setattr(launch, "claim_instance", lambda *a: None)

    def start(*a):
        raise SystemExit(7)
    monkeypatch.setattr(launch, "start_proxy", start)
    with pytest.raises(SystemExit):
        cli.run_headless(cli.build_parser().parse_args(["--headless", "--agent-proxy-port", "8099"]))
    assert path.exists()
