"""Passive checks: CSRF / non-session cookies are not HttpOnly findings; mixed content counts only
resources the browser fetches."""
from __future__ import annotations

import pytest

from blackwall import passive


def _flow(body: str = "", scheme: str = "https", set_cookies: tuple = ()) -> dict:
    return {"id": 1, "url": f"{scheme}://t.example/x", "scheme": scheme, "host": "t.example", "path": "/x",
            "method": "GET", "req_headers": [], "req_body": None, "status_code": 200, "source": "proxy",
            "resp_headers": [["Content-Type", "text/html"], *(["Set-Cookie", c] for c in set_cookies)],
            "resp_text": body}


def _httponly(name: str) -> bool:
    issues = passive.check_flow(_flow(set_cookies=(f"{name}=v; Path=/; Secure; SameSite=Lax",)))
    return any(i["type"] == "cookie-httponly" for i in issues)


@pytest.mark.parametrize("name", ["csrftoken", "XSRF-TOKEN", "_csrf", "csrf_token", "CSRF-Token", "_xsrf",
                                  "csrf", "x-csrf-token", "theme_author", "author", "username_hint"])
def test_csrf_and_non_session_cookies_are_not_httponly_findings(name):
    assert not _httponly(name)


@pytest.mark.parametrize("name", ["session", "sessionid", "PHPSESSID", "JSESSIONID", "connect.sid",
                                  "auth_token", "access_token", "authToken", "laravel_session", "ci_session",
                                  "__Host-session", "jwt", "remember_user_token", "refreshtoken", "auth",
                                  "ASP.NET_SessionId", "ASPSESSIONIDQASDFGHJ", ".ASPXAUTH", "user_id"])
def test_session_cookies_still_need_httponly(name):
    assert _httponly(name)


def _mixed(body: str) -> list:
    return [i for i in passive.check_flow(_flow("<html>" + body)) if i["type"] == "mixed-content"]


@pytest.mark.parametrize("rel", ["profile", "canonical", "alternate", "next", "prev", "author", "license",
                                 "pingback", "dns-prefetch", "preconnect", "help", "search", "me",
                                 "Canonical", "next prev"])
def test_link_the_browser_does_not_fetch_is_not_mixed_content(rel):
    assert _mixed(f'<link rel="{rel}" href="http://gmpg.org/xfn/11">') == []


@pytest.mark.parametrize("rel", ["stylesheet", "preload", "icon", "shortcut icon", "alternate stylesheet",
                                 "modulepreload", "manifest"])
def test_link_the_browser_fetches_is_still_mixed_content(rel):
    assert _mixed(f'<link rel="{rel}" href="http://cdn.example/a.css">')


def test_a_fetched_resource_after_a_skipped_link_is_still_found():
    got = _mixed('<link rel=profile href="http://gmpg.org/xfn/11"><link rel=stylesheet href="http://cdn.example/a.css">')
    assert got and got[0]["evidence"] == '<link rel=stylesheet href="http://cdn.example/a.css'


def test_script_is_still_mixed_content():
    assert _mixed('<script src="http://cdn.example/x.js"></script>')
