"""Third bug hunt: passwords in frames, forms and approvals, and the time masking takes."""
import json
import time

import pytest

from blackwall import approvalview
from blackwall.agentpolicy import masking


def test_a_socket_io_frame_is_read_as_the_json_it_carries():
    frame = '42' + json.dumps(["login", {"n": "pass:", "password": "X(SECRET"}])
    out, names = masking.mask_passwords(frame)
    assert "SECRET" not in out and out.startswith('42["login"') and '"pass:"' in out and names == ["password"]
    assert masking.mask_passwords(out)[0] == out
    assert "SECRET" not in masking.mask_passwords('42/chat,7' + frame[2:])[0]


@pytest.mark.parametrize("start", [" ", '"', "\n"])
def test_a_form_that_begins_with_a_blank_or_a_quote_keeps_its_other_fields(start):
    out, _ = masking.mask_passwords(start + 'x=pass:"&password=SECRET&role=ADMIN&z=1')
    assert "SECRET" not in out and out.endswith("&role=ADMIN&z=1")


def test_stray_quotes_do_not_hide_a_password_field():
    assert "SECRET" not in masking.mask_passwords("\n'\\\"=+x=&password=1SECRET<b>':\\\"&role=ADMIN")[0]


@pytest.mark.parametrize("piece", ['password:"&', "password:'&", 'password:["&', "a=%41&", "<password>a&", 'password:\\"'])
def test_masking_time_grows_with_the_length_only(piece):
    def cost(n):
        text, best = piece * (n // len(piece)), 9.0
        for _ in range(3):
            begin = time.process_time()
            masking.mask_passwords(text)
            best = min(best, time.process_time() - begin)
        return best
    assert cost(120_000) < 1.0          # (5 to 26 s before)


PARTS = ('--b\r\nContent-Disposition: form-data; name="password"\r\n\r\na&SECRET\r\n'
         '--b\r\nContent-Disposition: form-data; name="role"\r\n\r\nADMIN\r\n--b--\r\n')


def _shown(ctype, body):
    fact = {"raw": ("http://t.test/", [("Content-Type", ctype)], body.encode()), "method": "POST", "connect": None,
            "unsafe": True, "why": []}
    return approvalview._request(fact, 1, 100_000)[0]["body"]["text"]


def test_approval_masks_a_whole_multipart_password_with_an_ampersand():
    shown = _shown("multipart/form-data; boundary=b", PARTS)
    assert "SECRET" not in shown and "ADMIN" in shown


def test_approval_does_not_let_a_form_pose_as_multipart():
    body = '--b\r\nContent-Disposition: form-data; name=password\r\n\r\nx&role=ADMIN&z=1\r\n--b--'
    assert "role=ADMIN" in _shown("application/x-www-form-urlencoded", body)
