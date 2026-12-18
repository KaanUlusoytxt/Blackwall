"""authz.judge: a piece replaced in place (the user name in the nav) or a link to where we already are is not
"missing" content; a block that is really gone still is (gerileme-2)."""
import random
import secrets

from blackwall import active, authz

BODY = "<html><body>" + "".join(
    f"<tr><td>user{i} row data entry</td><td><a href='/admin/delete?username=user{i}'>Delete</a></td></tr>"
    for i in range(30)) + "</body></html>"
URL = "https://lab.test/admin"
ADMIN = ("<table><tr><td>carlos</td><td><a href='/admin/delete?username=carlos'>Delete</a></td></tr>"
         "<tr><td>wiener</td><td><a href='/admin/delete?username=wiener'>Delete</a></td></tr></table>")


def _resp(text):
    return active.Resp(200, text, [("Content-Type", "text/html")], 0.0)


def _page(nav):
    return f"<header><a href='/'>Home</a><p>|</p>{nav}</header>" + BODY


def _judge(orig_nav, rep_nav, url=URL):
    return authz.judge(_resp(_page(orig_nav)), _resp(_page(rep_nav)), None, url=url)[0]


# -- the PortSwigger-style repro: same page, only the user name in the nav differs -----------------
def test_id_in_nav_link_is_bypassed():
    assert _judge("<a href='/my-account?id=administrator'>My account</a>",
                  "<a href='/my-account?id=wiener'>My account</a>") == "bypassed"


def test_logged_in_as_is_bypassed():
    assert _judge("<p>Logged in as administrator</p>", "<p>Logged in as wiener</p>") == "bypassed"


def test_admin_link_and_id_is_bypassed():
    assert _judge("<a href='/admin'>Admin panel</a><p>|</p><a href='/my-account?id=administrator'>My account</a>",
                  "<a href='/my-account?id=wiener'>My account</a>") == "bypassed"


# -- a real missing block stays unknown -----------------------------------------------------------
PAD = "<p>Site navigation and footer text. </p>" * 120     # large enough for active.similar to call it the same


def test_missing_admin_block_still_unknown():
    for url in ("", URL):
        v, why = authz.judge(_resp(_page("") + PAD + ADMIN), _resp(_page("") + PAD), None, url=url)
        assert v == "unknown" and "missing" in why


# -- self/ancestor link rule ----------------------------------------------------------------------
LINK = "<a href='/admin'>Admin panel</a>"


def test_self_link_missing_is_bypassed():
    for url in ("https://lab.test/admin", "https://lab.test/admin/delete", "https://lab.test/admin/"):
        assert _judge(LINK, "", url) == "bypassed", url


def test_other_link_missing_is_unknown():
    for url in ("https://lab.test/", "https://lab.test/my-account", "https://lab.test/administrator"):
        assert _judge(LINK, "", url) == "unknown", url


def test_self_link_with_query_is_unknown():
    assert _judge("<a href='/admin?action=delete'>Delete all</a>", "", "https://lab.test/admin") == "unknown"


def test_self_link_other_host_is_unknown():
    assert _judge("<a href='https://other.test/admin'>Admin panel</a>", "", URL) == "unknown"


def test_self_link_without_url_is_unknown():
    assert _judge(LINK, "", "") == "unknown"


# -- replaced-in-place rule -----------------------------------------------------------------------
def test_single_token_replaced_is_unknown():
    assert _judge("<td>administrator</td>", "<td>wiener</td>") == "unknown"


def test_three_replaced_lines_is_unknown():
    o = "<p>Logged in as administrator</p><p>Role of administrator</p><p>Owner is administrator</p>"
    r = "<p>Logged in as wiener</p><p>Role of wiener</p><p>Owner is wiener</p>"
    assert _judge(o, r) == "unknown"
    # two of them are tolerated
    assert _judge(o.rsplit("<p>", 1)[0], r.rsplit("<p>", 1)[0]) == "bypassed"


def test_two_tokens_differ_is_unknown():
    assert _judge("<p>Logged in as administrator today</p>", "<p>Logged in as wiener yesterday</p>") == "unknown"


def test_replaced_with_different_punctuation_is_unknown():
    assert _judge("<p>Logged in as administrator</p>", "<p>Logged in as: wiener</p>") == "unknown"


# -- dynamic values only ----------------------------------------------------------------------------
def test_dynamic_values_only_is_bypassed():
    def dyn():
        tok = secrets.token_hex(16)
        return _page(f"<input name=csrf value={tok}><span>generated {random.randint(10**9, 10**10)}</span>")
    assert authz.judge(_resp(dyn()), _resp(dyn()), None, url=URL)[0] == "bypassed"


def test_link_to_the_requested_url_itself_is_not_missing_content():
    """PortSwigger "User ID controlled by request parameter", measured on the lab: the page links to itself
    (``/my-account?id=wiener``); without a session the same page comes back with the nav link ``/my-account``."""
    body = "<p>Your username is: wiener</p>" + "<p>Shop navigation and footer text of the page. </p>" * 120
    orig = "<header><a href=\"/my-account?id=wiener\">My account</a><p>|</p></header>" + body
    rep = "<header><a href=\"/my-account\">My account</a><p>|</p></header>" + body
    url = "https://lab.test/my-account?id=wiener"
    assert not authz.missing_content(orig, rep, url)
    assert authz.missing_content(orig, rep, "https://lab.test/my-account?id=carlos")      # another query: not "itself"
    assert authz.missing_content(orig, rep, "https://lab.test/other?id=wiener")
