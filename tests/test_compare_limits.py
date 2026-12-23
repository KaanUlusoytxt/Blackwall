"""Comparer: words / bytes mode on large texts falls back to a line diff (and says so) instead of running for minutes."""
import time

from blackwall import compare


def _pair(n_words: int) -> tuple[str, str]:
    toks = ["alpha", "beta", "=", "{", "}", "<div>", "1", "2"]
    a = [toks[(i * 7) % len(toks)] for i in range(n_words)]
    b = list(a)
    for i in range(0, n_words, 100):          # 1 % changed
        b[i] = "CHANGED"
    return " ".join(a), " ".join(b)


def test_large_words_compare_falls_back_to_lines_quickly():
    a, b = _pair(40_000)                        # ~120 KB: words mode took over a minute before
    assert len(a) > compare.LIMITS["words"]
    t0 = time.process_time()
    r = compare.diff(a, b, "words")
    assert time.process_time() - t0 < 5
    assert r["mode"] == "lines" and r["fallback_from"] == "words" and r["fallback_limit"] == compare.LIMITS["words"]
    assert not r["identical"] and r["changes"] >= 1


def test_large_bytes_compare_falls_back_too():
    a, b = _pair(5_000)
    assert len(a) > compare.LIMITS["bytes"]
    r = compare.diff(a, b, "bytes")
    assert r["fallback_from"] == "bytes" and r["mode"] == "lines"


def test_small_text_keeps_the_asked_mode():
    r = compare.diff("a b c", "a x c", "words")
    assert r["mode"] == "words" and "fallback_from" not in r and r["changes"] == 1


def test_lines_over_its_limit_is_still_refused():
    big = "x\n" * (compare.LIMITS["lines"] // 2 + 1)
    try:
        compare.diff(big, "y", "lines")
    except ValueError as exc:
        assert "too large" in str(exc)
    else:
        raise AssertionError("expected ValueError")
