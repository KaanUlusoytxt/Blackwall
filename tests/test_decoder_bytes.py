"""Decoder chains carry bytes between steps; text is made only to show a step's output."""
from blackwall import tools


def _out(text, ops):
    steps = tools.run_pipeline(text, ops)
    assert all(s["error"] is None for s in steps), steps
    return [s["output"] for s in steps]


def test_base64_decode_then_hex_keeps_the_byte():
    # 0xFF is not UTF-8: decoding it to text between the steps gave "efbfbd" (U+FFFD)
    assert _out("/w==", ["base64-decode", "hex-encode"])[-1] == "ff"
    assert _out("_w", ["base64url-decode", "hex-encode"])[-1] == "ff"


def test_url_and_hex_decode_keep_binary_bytes():
    assert _out("%ff%00A", ["url-decode", "hex-encode"])[-1] == "ff0041"
    assert _out("%ff", ["url-decode", "base64-encode"])[-1] == "/w=="
    assert _out("ff fe", ["hex-decode", "url-encode-all"])[-1] == "%FF%FE"
    assert _out("ff", ["hex-decode", "url-encode"])[-1] == "%FF"
    assert _out("ff", ["hex-decode", "md5"])[-1] == "00594fd4f42ba43fc1ca0427a0576295"


def test_binary_step_is_shown_with_replacement_only_in_the_output():
    outs = _out("/w==", ["base64-decode", "base64-encode"])
    assert outs == ["�", "/w=="]


def test_text_chains_unchanged():
    assert _out("héllo", ["url-encode"]) == ["h%C3%A9llo"]
    assert _out("h%C3%A9llo", ["url-decode", "html-dec-entities"])[-1] == "&#104;&#233;&#108;&#108;&#111;"
    assert _out("héllo", ["base64-encode", "base64-decode"])[-1] == "héllo"
    assert tools.apply_op("hex-encode", "é") == "c3a9"
