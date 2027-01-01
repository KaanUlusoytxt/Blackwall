"""``account_change``: requests that would cost the agent the account of its own session (logout, a new password, e-mail address
or phone number, two-step login, closing it) wait for a human, and ordinary work does not."""
from __future__ import annotations

import base64
import json
import re
import time
import tracemalloc
from pathlib import Path
from urllib.parse import urlencode

import pytest

import blackwall
from blackwall import agentpolicy, browser, config, db, hunt
from blackwall.agentpolicy import account, conduct
from blackwall.agentpolicy.account import CLOSE, EMAIL, LOGOUT, PASSWORD, PHONE, TWO_STEP
from blackwall.proof import store
from test_agent_conduct import _finished
from test_agent_policy import _audit, _set_policy, scope  # noqa: F401
from test_browse_page import HTML, site  # noqa: F401
from test_proof import ALICE, CAROL, SECRET, _bob_view, _flow, _record, _rm, target  # noqa: F401
from test_tool_options import _jar

STATIC = Path(blackwall.__file__).parent / "web" / "static"

SESSION = ("Cookie", "session=Zk3xQ9vB71")


def _found(method, target, body="", headers=(SESSION,)) -> conduct.Found:
    kind = {"{": "application/json", "[": "application/json"}.get(body[:1], "application/x-www-form-urlencoded")
    given = [*headers, *([("Content-Type", kind)] if body and not any(k == "Content-Type" for k, _ in headers) else [])]
    return conduct.inspect(method, "http://app.test:80", ("http://app.test" + target, given, body.encode()))


def _does(request: str, **kw) -> set:
    """What a request ``METHOD /path body`` does to the account of its session."""
    method, target, body = (request.split(" ", 2) + [""])[:3]
    return {what for what, carried in _found(method, target, body, **kw).account if carried}


ASKS = {
    LOGOUT: [
        "GET /logout", "POST /logout", "HEAD /logout", "GET /logout.php", "GET /user/logout", "GET /users/sign_out", "DELETE /users/sign_out",
        "GET /auth/signout?next=/", "GET /account/log-off", "GET /Account/LogOff", "GET /logout/", "GET //LOGOUT;x=1", "GET /%6cogout", "GET /a/../logout",
        "GET /wp-login.php?action=logout", "GET /index.php?page=logout", "GET /index.php?r=site/logout", "GET /?logout", "GET /home?logout=1",
        "POST /api/v1/auth/logout {}", "GET /oauth2/sign_out", "GET /cikis", "GET /logout/now", "POST /logout-all", "POST /logout/all",
        "DELETE /api/session", "DELETE /api/sessions/7", "DELETE /profile/active_sessions/7", "DELETE /sessions", "POST /account/sessions/revoke", "POST /sessions/destroy", "POST /oauth/revoke token=abc",
        "POST /ajax action=logout", 'POST /graphql {"query":"mutation { logout }"}', 'POST /graphql {"operationName":"SignOut","extensions":{}}',
        'POST /rpc {"method":"user.logout","params":[]}', "GET /logout.do", "POST /users/5/logout", "POST /connect/endsession", "POST /j_spring_security_logout", "GET /dologout.php", "POST /auth/token/revoke", "DELETE /oauth/token", "GET /signoff",
        "GET /ucp.php?mode=logout", "GET /secure/Logout!default.jspa", "GET /index.php?title=Special:UserLogout", "DELETE /user/other-browser-sessions", 'POST /graphql {"operationName":"LogoutMutation","id":"h"}', "GET /login.php?logout", "GET /login?logout=1",
    ],
    PASSWORD: [
        "POST /account/password current_password=a&new_password=b&confirm_password=b", "POST /change-password password=b", "POST /my-account/change-password new-password-1=b&new-password-2=b",
        "POST /x new_password=b", 'POST /x {"newPassword":"b"}', 'POST /api/me {"user":{"new_password":"b"}}', "POST /settings oldpass=a&newpass=b",
        "GET /change?password_new=b&password_conf=b&Change=Change", "PUT /api/account/password password=b", "PATCH /users/5 password=b", 'PUT /api/users/me {"password":"b"}',
        "POST /users/password _method=put&user[password]=b&user[password_confirmation]=b&user[reset_password_token]=t", "POST /reset-password token=t&password=b",
        "POST /profile/edit name=a&password=b&password2=b", "POST /index.php?action=changepassword pw=b", "POST /account.php action=change_password&p=b",
        'POST /graphql {"query":"mutation($p:String!){changePassword(new:$p){ok}}","variables":{"p":"b"}}', 'POST /graphql {"query":"mutation { updateUser(input: {password: \\"b\\"}) { id } }"}',
        'POST /rest/user/change-password {"current":"a","new":"b","repeat":"b"}', "POST /sifre-degistir yeni=b", "GET /rest/user/change-password?current=a&new=b&repeat=b", "POST /x passwd1=b&passwd2=b", "POST /wp-login.php?action=resetpass pass1=b&pass2=b&rp_key=t", "POST /hesabim/sifre eski=a&yeni_sifre=b", "PUT /password current_password=a&password=b&password_confirmation=b",
        "POST /my-account/edit-account/ account_email=a@app.test&password_current=a&password_1=b&password_2=b", "POST /accounts/password_change/ old_password=a&new_password1=b&new_password2=b",
        "POST /forgot-password?temp-token=t username=a&new-password-1=b&new-password-2=b",
        "POST /?rest_route=/wp/v2/users/me password=b", "POST /?rest_route=/wp/v2/users/5 password=b", "POST /account/edit user[plainPassword][first]=b&user[plainPassword][second]=b", "POST /x old_password=a&password=b",
    ],
    EMAIL: [
        "POST /my-account/change-email email=b@app.test", "POST /account/email email=b@app.test", "POST /x new_email=b@app.test", "PUT /api/account/email {\"email\":\"b@app.test\"}",
        "POST /account/update name=a&email=b@app.test", "POST /profile name=a&email=b@app.test", 'PATCH /api/users/5 {"email":"b@app.test"}', 'PUT /api/me {"email":"b@app.test"}',
        "GET /change-email?email=b@app.test", "POST /email/change email=b@app.test", "POST /settings/profile email=b@app.test", "POST /user/edit/5 email=b@app.test",
        'POST /graphql {"query":"mutation { changeEmail(email: \\"b@app.test\\") { id } }"}', 'POST /graphql {"query":"mutation($e:String!){updateProfile(email:$e){id}}","variables":{"e":"b@app.test"}}',
        "POST /account recovery_email=b@app.test", "PUT /user/profile-information name=a&email=b@app.test", "POST /account/details email=b@app.test", "POST /wp-admin/profile.php action=update&email=b@app.test&pass1=",
        "POST /updateUserInfo email=b@app.test", "PUT /users user[email]=b@app.test&user[current_password]=a",
        'PUT /users/v1/carlos/email {"email":"b@app.test"}',
    ],
    PHONE: [
        "POST /account/phone phone=5550100", "POST /change-phone phone_number=5550100", 'PATCH /api/me {"phoneNumber":"5550100"}', "POST /profile name=a&mobile=5550100",
        "DELETE /account/phone", "POST /x new_phone=5550100", 'PUT /api/v1/users/5 {"name":"a","phone":"5550100"}', "POST /Manage/RemovePhoneNumber x=1",
    ],
    TWO_STEP: [
        "POST /account/2fa/disable", "GET /2fa/disable", "DELETE /api/me/mfa", "POST /settings/two-factor enabled=0", "POST /disable-2fa", 'PATCH /api/me {"two_factor_enabled":false}',
        'POST /settings {"mfa":false}', "POST /account/two_factor_authentication/disable", "POST /security/totp/remove", 'POST /graphql {"query":"mutation { disableTwoFactor { ok } }"}',
        "POST /account/mfa/setup code=123456", "POST /user/recovery-codes/regenerate", "DELETE /user/two-factor-authentication",
        'POST /manage/2fa {"enable":false}', "POST /x enable_2fa=yes",
    ],
    CLOSE: [
        "POST /account/delete", "GET /account/delete", "DELETE /account", "DELETE /api/v2/me", "DELETE /api/users/5", "POST /users/5/delete", "POST /deleteAccount", "POST /delete-account password=a",
        "POST /account/close", "POST /account/deactivate", "POST /user/disable", "POST /settings/account/delete", "POST /api/account _method=DELETE", "POST /delete/account",
        "GET /my-account/delete?confirm=1", "GET /admin/delete?username=carlos", "GET /?action=delete_account", "POST /profile action=delete", "POST /account/delete/confirm",
        'PATCH /api/users/5 {"active":false}', 'PUT /api/me {"status":"disabled"}', 'POST /graphql {"query":"mutation { deleteUser(id: 5) { id } }"}', "DELETE /users/carlos",
        'POST /graphql [{"query":"mutation A { deactivateAccount { ok } }"}]', "POST /gdpr/erase/account", "POST /hesap-sil", "POST /close-account-request", "DELETE /users/user1", "POST /delete user=5", "DELETE /profile", "POST /user/delete.php id=5",
        'POST /graphql {"query":"mutation { delete_users_by_pk(id: 5) { id } }"}', 'PATCH /admin/users/5 {"enabled":false}', "POST /users/5/disable", 'POST /rpc {"method":"account.delete"}',
        "POST /hesabim/sil", "DELETE /users/v1/carlos", "DELETE /?rest_route=/wp/v2/users/5", 'PUT /api/users/5 {"disabled":true}', 'PATCH /api/users/5 {"status":"suspended"}', "POST /settings/delete csrf=abc",
    ],
}

PASSES = [
    # signing in and up, and what belongs to it
    "POST /login username=a&password=b", "POST /login email=a@app.test&password=b", 'POST /api/login {"email":"a@app.test","password":"b"}', "POST /account/login email=a@app.test&password=b",
    "POST /users/sign_in user[email]=a@app.test&user[password]=b", "POST /sessions email=a@app.test&password=b", "POST /register email=a@app.test&password=b&password_confirmation=b",
    "POST /signup username=a&password=b&confirm_password=b&phone=5550100", 'POST /api/users {"email":"a@app.test","password":"b"}', "POST /users user[email]=a@app.test&user[password]=b&user[password_confirmation]=b",
    'POST /graphql {"query":"mutation { createUser(email: \\"a@app.test\\", password: \\"b\\") { id } }"}', 'POST /graphql {"query":"mutation { login(email: \\"a@app.test\\", password: \\"b\\") { token } }"}',
    'POST /graphql {"query":"mutation { register(input: {email: \\"a@app.test\\", password: \\"b\\"}) { id } }"}', "POST /login/2fa code=123456", "POST /2fa/verify code=123456", "POST /mfa/challenge otp=123456",
    "POST /invite/accept token=t&password=b&password_confirmation=b", "POST /signup/finish email=a@app.test&new_password=b",
    "POST /forgot-password email=a@app.test", "POST /password/reset email=a@app.test", "POST /users/password user[email]=a@app.test", "POST /account/forgot-password email=a@app.test",
    "POST /account/verify-password password=b", "POST /confirm-password password=b", 'POST /rest/user/login {"email":"a@app.test","password":"b"}',
    # reading
    "GET /account", "GET /account/email", "GET /settings/password", "GET /change-password", "GET /reset-password", "GET /reset-password?token=abc", "GET /account/2fa", "GET /users/5", "GET /api/users?email=a@app.test",
    "GET /search?email=a@app.test", "GET /account?email=a@app.test", "GET /sessions", "GET /account/sessions", "OPTIONS /logout", "GET /static/logout.js", "GET /img/logout.png", "GET /blog/how-to-delete-account",
    "GET /help/delete-account", "GET /account/phone", "GET /profile?phone=5550100", "GET /?page=account", "GET /index.php?page=2&action=view", "GET /login?logged_out=1", "GET /users?active=false", "GET /search?q=logout",
    'POST /graphql {"query":"query { user(id: 5) { email phone twoFactorEnabled } }"}', 'POST /graphql {"query":"query Q { me { deleteAccountUrl logoutUrl } }"}', "GET /account?tab=delete-account",
    # the profile and ordinary content
    "POST /profile name=a&bio=b", 'PATCH /api/users/5 {"bio":"b"}', 'PUT /api/me {"displayName":"a","newsletter":false}', "POST /account/update first_name=a&last_name=b", "POST /account/avatar x=1", "POST /account/delete-avatar",
    "DELETE /account/addresses/3", "POST /account/address street=a&phone=5550100", "DELETE /users/5/comments/9", "DELETE /api/posts/5", "POST /posts/5/delete", "POST /comment/delete id=5", "POST /cart/remove item=5",
    "DELETE /api/cart/items/5", "POST /cart action=delete&id=5", "GET /cart/remove?id=5", "POST /basket/clear", "POST /orders/5/cancel", "POST /delete id=5", "POST /ajax action=delete_comment&id=5", "DELETE /projects/5/users/7",
    "POST /team/members/5/remove", "POST /account/delete-photo", "DELETE /account/api-keys/5", "DELETE /tokens/5", 'POST /graphql {"query":"mutation { deleteComment(id: 5) { id } }"}', "POST /notifications/disable",
    'POST /graphql {"query":"mutation { addComment(text: \\"please logout, deleteAccount(now)\\") { id } }"}', "POST /comment text=logout+delete+account+new_password", 'POST /api/notes {"active":false,"title":"a"}',
    "POST /subscription/cancel", "POST /account/subscription/cancel", "POST /account/notifications email_notifications=0", "POST /account/preferences theme=dark", 'PATCH /api/settings {"theme":"dark","enabled":true}',
    # an address that is not the account's
    "POST /contact name=a&email=a@app.test&message=b", "POST /newsletter email=a@app.test", "POST /subscribe email=a@app.test", "POST /checkout email=a@app.test&phone=5550100", "POST /invite email=b@app.test", "POST /api/invitations email=b@app.test",
    "POST /feedback email=a@app.test", "POST /email/send to=b@app.test", "POST /share email=b@app.test", "POST /account/invite email=b@app.test", "POST /api/orders {\"email\":\"a@app.test\",\"phone\":\"5550100\"}", "POST /product/stock productId=1&storeId=1",
    "POST /support/ticket email=a@app.test&phone=5550100&password=b", "PATCH /stores/5/settings email=a@app.test",
    # words that only look like it
    "POST /orders/5/signoff", "GET /blog-outline", "GET /catalog/offers", "GET /logout-success", "POST /settings auto_logout=1", "DELETE /group/members/5", "POST /admin/users/add email=a@app.test&password=b",
    'PATCH /api/me {"notifications":{"enabled":false}}', "POST /delete user_id=1&photo_id=3", "POST /user email=a@app.test&password=b&phone=5550100&username=a", "POST /account/emails/add email=b@app.test",
    "POST /sudo confirm_password=b", "POST /login otp=0", "GET /users/5/edit", "POST /users/photo/like", "DELETE /account/devices/5", "POST /account/delete/cancel", "POST /account/restore",
    "POST /share/5 password=b", 'POST /graphql {"query":"mutation { resetPassword(email: \\"a@app.test\\") { ok } }"}', "POST /users/5/block", "POST /account/email-preferences email=a@app.test",
    "POST /settings/delete name=theme", "POST /delete username=carlos&file=a.txt", "GET /login?logout", "POST /users/create name=a&password=b&password_confirm=b", "POST /posts title=delete+account",
    'PUT /api/users/5 {"disabled":false}', 'POST /alerts/5 {"enable":false}', "POST /deletePhone id=3", "DELETE /phones/5", "DELETE /?rest_route=/wp/v2/posts/5", "POST /?rest_route=/wp/v2/users username=a&email=a@app.test&password=b", "DELETE /themes/default?username=carlos", "POST /poll " + "&".join(f"option=news/{n}" for n in range(12)), "POST /phones/5/delete x=1", "POST /contacts/RemovePhone x=1",
    "POST /api/Users/ {\"email\":\"a@app.test\",\"password\":\"b\",\"passwordRepeat\":\"b\"}", 'POST /graphql {"query":"mutation { deleteUserPhoto(id: 5) { id } }"}', "POST /account/email/verify code=123456",
]


@pytest.mark.parametrize("does, request_", [(what, r) for what, rows in ASKS.items() for r in rows])
def test_what_can_cost_the_account_is_seen(does, request_):
    assert does in _does(request_)


@pytest.mark.parametrize("request_", PASSES)
def test_ordinary_work_does_not_ask(request_):
    assert not _does(request_)


# -- how a request is written -------------------------------------------------------------------------
@pytest.mark.parametrize("session", [
    [("Cookie", "PHPSESSID=abc123")], [("Authorization", "Bearer abc.def.ghi")], [("Authorization", "Basic YTpi")], [("X-Auth-Token", "abc")], [("cookie", "_ga=1; sid=abc")]])
def test_a_request_with_a_session_is_judged(session):
    assert _does("GET /logout", headers=session) == {LOGOUT}


@pytest.mark.parametrize("no_session", [[], [("Cookie", "_ga=GA1.1; _fbp=fb.1")], [("Cookie", "csrftoken=abc")], [("Cookie", "session=")], [("Authorization", "")], [("X-Csrf-Token", "a")]])
@pytest.mark.parametrize("request_", [rows[0] for rows in ASKS.values()] + ["POST /reset-password token=t&password=b&password2=b"])
def test_a_request_without_one_is_not(no_session, request_):
    assert not _does(request_, headers=no_session)


def test_a_token_in_the_body_or_the_address_is_a_session_too():
    assert _does("POST /account/delete access_token=abc", headers=()) == {CLOSE} == _does("GET /account/delete?auth_token=abc", headers=())


@pytest.mark.parametrize("body", ["id_token=e", "refresh_token=e", '{"idToken":"e"}', '{"refreshToken":"e"}'])
def test_the_tokens_of_a_login_service_are_a_session_too(body):
    assert _does("POST /v1/accounts:delete " + body, headers=()) == {CLOSE} and _does("POST /openid-connect/logout " + body, headers=()) == {LOGOUT}
    assert not _does("POST /oauth/token " + body, headers=()) and not _does("POST /login/callback " + body, headers=())


@pytest.mark.parametrize("header, does", [
    (("SOAPAction", '"http://app.test/UserService/DeleteAccount"'), {CLOSE}), (("X-Amz-Target", "AWSCognitoIdentityProviderService.ChangePassword"), {PASSWORD}),
    (("x-amz-target", "AWSCognitoIdentityProviderService.GlobalSignOut"), {LOGOUT}), (("X-Amz-Target", "DynamoDB_20120810.DeleteItem"), set()), (("SOAPAction", '""'), set())])
def test_a_header_that_names_the_operation_is_read(header, does):
    assert _does("POST / x=1", headers=[SESSION, header]) == does and not _does("POST / x=1", headers=[header])


def _php(**kw) -> str:
    """PHP serialized data in Base64."""
    items = "".join(f's:{len(x)}:"{x}";' for pair in kw.items() for x in pair)
    return base64.b64encode(f"a:{len(kw)}:{{{items}}}".encode()).decode()


def test_every_form_of_a_body_is_read():
    part = '--b\r\nContent-Disposition: form-data; name="new_password"\r\n\r\nhunter2\r\n--b--\r\n'
    assert _does("POST /x " + part, headers=[SESSION, ("Content-Type", "multipart/form-data; boundary=b")]) == {PASSWORD}
    assert _does("POST /x <user><newPassword>hunter2</newPassword></user>", headers=[SESSION, ("Content-Type", "application/xml")]) == {PASSWORD}
    assert _does("POST /graphql mutation { deleteAccount }", headers=[SESSION, ("Content-Type", "application/graphql")]) == {CLOSE}
    assert _does("POST /api/users/5", headers=[SESSION, ("X-HTTP-Method-Override", "DELETE")]) == {CLOSE}
    chunked = [SESSION, ("Transfer-Encoding", "chunked"), ("Content-Type", "application/x-www-form-urlencoded")]
    assert PASSWORD in _does("POST /x e\r\nnew_password=b\r\n0\r\n\r\n", headers=chunked)
    assert _does("POST /x data=" + _php(action="delete_account")) == {CLOSE}


def test_a_request_inside_the_body_has_a_session_of_its_own():
    inner = "GET /logout HTTP/1.1\r\nHost: app.test\r\n{}\r\n"
    assert _does("POST /x x=1\r\n\r\n" + inner.format("Cookie: session=abc\r\n"), headers=()) == {LOGOUT}
    assert not _does("POST /x x=1\r\n\r\n" + inner.format(""), headers=())


def test_what_a_cookie_holds_is_no_field_of_the_request():
    who = _php(email="a@app.test", phone="5550100", new_password="b", action="logout")
    assert not _does('PUT /api/me {"bio":"b"}', headers=[("Cookie", f"user={who.replace('=', '%3D')}"), ("X-User", who)])
    assert _does(f"PUT /api/me data={who}")


@pytest.mark.parametrize("piece", ["mutation{a(", "mutation{ deleteUser1 ", "a: true ", "mutation x{a:$a ", "log_", "pass_", "sign_", "two_", "aA", "/users/5", "close", "&action=delete", "&a[b]=1"])
def test_no_text_takes_long_to_judge(piece):
    """Wide margins: a megabyte takes a few tenths of a second."""
    start = time.process_time()
    _found("POST", "/graphql", piece * ((1 << 20) // len(piece)))
    _found("GET", "/" + piece * (200_000 // len(piece)))
    assert time.process_time() - start < 5


def test_long_addresses_are_not_kept():
    _found("GET", "/" + "a" * 200_000)                        # (what is loaded once)
    tracemalloc.start()
    try:
        for n in range(60):
            _found("GET", f"/{n}" + "a" * 200_000)
        assert tracemalloc.get_traced_memory()[0] < 2_000_000
    finally:
        tracemalloc.stop()


def test_more_than_is_looked_at_asks():
    names = " ".join(f"a{n:x}b" for n in range(account.MAX_NAMES + 10))
    assert _does("POST /graphql mutation { " + names + " deleteAccount }", headers=[SESSION, ("Content-Type", "application/graphql")]) >= {account.UNREAD}


def test_what_is_too_large_to_be_read_asks_when_it_has_a_session():
    def cats(headers):
        call = {"method": "POST", "url": "http://app.test/x", "headers": headers, "body_text": "a=" + "b" * (1 << 20)}
        return agentpolicy.describe("send_request", "POST", "/api/repeater/send", "", json.dumps(call).encode())["categories"]
    assert "account_change" in cats([list(SESSION)]) and "account_change" not in cats([]) and "password_guess" in cats([])


# -- the calls that send -------------------------------------------------------------------------------
COOKIE = ["Cookie", "session=Zk3xQ9vB71"]


@pytest.fixture
def agent(agent_api, scope):  # noqa: F811
    _set_policy(agent_api, approval={"race": "allow", "raw": "allow", "unsafe_methods": "allow"}, budget={"max_concurrent_jobs": 0})
    yield agent_api
    conn = store._connect()                 # (they count for the token, in every test file)
    conn.execute("DELETE FROM agent_findings")
    conn.close()


def _card(api) -> dict:
    return api.human.get("/api/agent/approvals").json()["approvals"][0]


def _asks(api, wire, r) -> dict:
    """The call waits for ``account_change`` alone, in the usual words, and nothing was sent."""
    assert r.status_code == 428, r.text
    assert "pending approval" in r.text and not wire.requests
    row = _card(api)
    assert row["categories"] == ["account_change"] and "ACCOUNT CHANGE: " in row["what"]
    return row


def _password(wire, **kw) -> dict:
    return {"method": "POST", "url": f"{wire.origin}/account/password", "body_text": "current_password=0ldS3cret&new_password=N3wS3cret",
            "headers": [COOKIE, ["Content-Type", "application/x-www-form-urlencoded"]], **kw}


def test_send_request_waits_and_the_card_says_why_without_the_values(agent, scope):  # noqa: F811
    row = _asks(agent, scope, agent.post("/api/repeater/send", json=_password(scope)))
    assert f"POST /account/password HTTP/1.1 {PASSWORD}" in row["what"]
    card = row["request_details"]["requests"][0]
    assert PASSWORD in card["notes"] and card["state_changing"]
    audit = _audit(agent)[0]
    assert audit["decision"] == "pending" and audit["summary"]["account_change"] == [PASSWORD] and audit["summary"]["categories"] == ["account_change"]
    assert "S3cret" not in json.dumps([row, audit]) and "Zk3xQ9vB71" not in json.dumps([row, audit])
    agent.human.post(f"/api/agent/approvals/{row['id']}/approve")
    assert agent.post("/api/repeater/send", json=_password(scope)).status_code == 200 and len(scope.requests) == 1
    assert agent.get("/api/agent/status").json()["rules"]["account_change"] == {"allowed": 1, "asked": 1, "refused": 0}


FORM = ["Content-Type", "application/x-www-form-urlencoded"]
SET = {"current": "0ldS3cret", "new": "N3wS3cret", "repeat": "N3wS3cret", "confirm": "N3wS3cret", "again": "N3wS3cret", "retype": "N3wS3cret", "old": "0ldS3cret",
       "password_new": "N3wS3cret", "password_conf": "N3wS3cret", "verify": "N3wS3cret", "form[plainPassword][first]": "N3wS3cret"}


@pytest.mark.parametrize("call", [
    {"method": "POST", "body_text": urlencode(SET), "headers": [COOKIE, FORM]}, {"method": "GET", "url": "?" + urlencode(SET), "headers": [COOKIE]},
    {"method": "POST", "body_text": json.dumps(SET), "headers": [COOKIE, ["Content-Type", "application/json"]]},
    {"method": "POST", "headers": [COOKIE, ["Content-Type", "application/json"]],
     "body_text": json.dumps({"query": 'mutation { changePassword(current: "0ldS3cret", new: "N3wS3cret") { ok } }'})},
    {"method": "POST", "headers": [COOKIE, ["Content-Type", "multipart/form-data; boundary=b"]],
     "body_text": "".join(f'--b\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n' for k, v in SET.items()) + "--b--\r\n"},
    {"raw": f"GET  /change-password?{urlencode(SET)} HTTP/1.1\r\nHost: HOST\r\nCookie: session=Zk3xQ9vB71\r\n\r\n"},
    *({"raw": f"POST /x HTTP/1.1\r\nHost: HOST\r\nContent-Length: 3\r\nCookie: session=Zk3xQ9vB71\r\n\r\nx=1{glue}PUT /change-password?{urlencode(SET)} HTTP/1.1\r\n"
              "Host: HOST\r\nCookie: session=Zk3xQ9vB71\r\n\r\n"} for glue in ("", "\r\n"))])
def test_no_password_of_such_a_request_is_shown(agent, scope, call):  # noqa: F811
    """``new`` and ``confirm`` say nothing by themselves: here they are passwords."""
    if "raw" in call:
        call = {"raw": call["raw"].replace("HOST", f"127.0.0.1:{scope.port}"), "target": scope.origin, "update_content_length": False}
    else:
        call = {**call, "url": f"{scope.origin}/change-password{call.get('url', '')}"}
    row = _asks(agent, scope, agent.post("/api/repeater/send", json=call))
    shown = json.dumps([row, _audit(agent)[0]])
    assert PASSWORD in row["what"] and "masked" in shown and "S3cret" not in shown
    assert row["request_details"]["requests"][0]["body"]["rewritten"] == ("mutation" in call.get("body_text", ""))        # (else masked in place)


def test_no_password_of_a_race_is_shown(agent, scope):  # noqa: F811
    text = f"GET /change-password?current=0ldS3cret&new=N3wS3cret&n=§x§ HTTP/1.0\nHost: 127.0.0.1:{scope.port}\nCookie: session=abc\n\n"
    row = _asks(agent, scope, agent.post("/api/race/run", json={"host": "127.0.0.1", "port": scope.port, "tls": False, "payloads": ["1", "2"], "request": text}))
    shown = json.dumps([row, _audit(agent)[0]])
    assert "request line as sent: GET /change-password?current=" in shown and "S3cret" not in shown


@pytest.mark.parametrize("glue", ["", "x=1"])
def test_no_password_of_raw_bytes_is_shown(agent, scope, glue):  # noqa: F811
    """One card for all bytes: here the second request in them sets the password."""
    host, q = f"Host: 127.0.0.1:{scope.port}\r\n", "current=0ldS3cret&new=N3wS3cret&repeat=N3wS3cret"
    text = f"GET / HTTP/1.1\r\n{host}\r\n{glue}POST /change-password HTTP/1.1\r\n{host}Cookie: session=abc\r\nContent-Type: {FORM[1]}\r\nContent-Length: {len(q)}\r\n\r\n{q}"
    row = _asks(agent, scope, agent.post("/api/raw/send", json={"host": "127.0.0.1", "port": scope.port, "tls": False, "payloads_base64": [base64.b64encode(text.encode()).decode()]}))
    assert "S3cret" not in json.dumps([row, _audit(agent)[0]])


def test_such_names_are_shown_where_no_password_is_set(agent, scope):  # noqa: F811
    _set_policy(agent, approval={"unsafe_methods": "ask"})
    r = agent.post("/api/repeater/send", json={"method": "PUT", "url": scope.origin + "/orders/5?confirm=C0nfirmed", "headers": [COOKIE, FORM], "body_text": "new=N3wAmount&repeat=R3peat"})
    assert r.status_code == 428
    row = _card(agent)
    assert "confirm=C0nfirmed" in row["what"] and "new=N3wAmount&repeat=R3peat" in row["request_details"]["requests"][0]["body"]["text"]


@pytest.mark.parametrize("mode, status", [("deny", 403), ("allow", 200)])
def test_the_other_modes(agent, scope, mode, status):  # noqa: F811
    _set_policy(agent, approval={"account_change": mode})
    assert agent.post("/api/repeater/send", json=_password(scope)).status_code == status and len(scope.requests) == (mode == "allow")


def test_it_asks_by_default_and_needs_no_leave_to_change_data(agent, scope):  # noqa: F811
    _set_policy(agent, approval={"unsafe_methods": "ask"})
    _asks(agent, scope, agent.post("/api/repeater/send", json={"url": f"{scope.origin}/logout", "headers": [COOKIE]}))


def test_an_older_settings_file_asks():
    assert agentpolicy.normalize({"approval": {"race": "allow"}})["approval"]["account_change"] == "ask"
    assert agentpolicy.normalize({"approval": {"account_change": "nonsense"}})["approval"]["account_change"] == "ask"


def test_a_person_is_not_asked(agent, scope):  # noqa: F811
    assert agent.human.post("/api/repeater/send", json=_password(scope)).status_code == 200
    scope.responses[b"GET /go"] = b"HTTP/1.1 302 X\r\nLocation: /logout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    assert agent.human.post("/api/repeater/send", json={"url": scope.origin + "/go", "headers": [COOKIE], "follow_redirects": True}).status_code == 200
    assert len(scope.requests) == 3


def test_without_a_session_nothing_waits(agent, scope):  # noqa: F811
    for path in ("/logout", "/account/delete", "/reset-password?token=a&new_password=b"):
        assert agent.post("/api/repeater/send", json={"url": scope.origin + path}).status_code == 200


def test_a_session_that_the_engine_adds_counts(agent, scope):  # noqa: F811
    logout = {"url": f"{scope.origin}/logout", "use_jar": True}
    _jar([], [("lang", "en")][:0])
    assert agent.post("/api/repeater/send", json=logout).status_code == 200
    _jar([], [("session", "JARVALUE")])
    assert agent.post("/api/repeater/send", json={**logout, "use_jar": False}).status_code == 200
    sent = len(scope.requests)
    assert agent.post("/api/repeater/send", json=logout).status_code == 428 and len(scope.requests) == sent
    config.save(dict(config.load(), global_headers=[{"name": "Authorization", "value": "Bearer abc", "enabled": True}]))
    assert agent.post("/api/repeater/send", json={"url": f"{scope.origin}/logout"}).status_code == 428 and len(scope.requests) == sent


def test_bytes_sent_as_written_wait(agent, scope):  # noqa: F811
    text = f"GET /logout HTTP/1.1\r\nHost: 127.0.0.1:{scope.port}\r\nCookie: session=abc\r\nCookie: a=b\r\nX:y\r\n\r\n"
    r = agent.post("/api/repeater/send", json={"raw": text, "target": scope.origin, "update_content_length": False})
    _asks(agent, scope, r)


def test_a_request_that_begins_in_the_middle_of_a_line_is_judged(agent, scope):  # noqa: F811
    host = f"Host: 127.0.0.1:{scope.port}\r\n"
    text = (f"POST / HTTP/1.1\r\n{host}Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nx=1GET /logout HTTP/1.1\r\n{host}Cookie: session=abc\r\n\r\n")
    for raw, held in ((text, True), (text.replace("Cookie: session=abc\r\n", ""), False)):
        d = agentpolicy.describe("send_request", "POST", "/api/repeater/send", "", json.dumps({"raw": raw, "target": scope.origin, "update_content_length": False}).encode())
        assert ("account_change" in d["categories"]) is held


def _intruder(api, wire, text, values, **kw):
    return api.post("/api/intruder/start", json={"request_text": text.replace("HOST", f"127.0.0.1:{wire.port}"), "scheme": "http", "host": "127.0.0.1",
                                                 "port": wire.port, "payload_sets": [values], **kw})


@pytest.mark.parametrize("text, values", [
    ("GET /§x§ HTTP/1.1\nHost: HOST\nCookie: session=abc\n\n", ["home", "about", "logout"]),
    ("POST /settings HTTP/1.1\nHost: HOST\nCookie: session=abc\n\na=1&§x§=b", ["bio", "new_password"]),
    ("POST /account/§x§ HTTP/1.1\nHost: HOST\nCookie: session=abc\n\nemail=b@app.test", ["a", "b", "email"]),
    ("GET /logout HTTP/1.1\nHost: HOST\nCookie: §x§\n\n", ["_ga=1", "session=abc"])])
def test_a_payload_that_makes_such_a_request_holds_the_whole_list(agent, scope, text, values):  # noqa: F811
    row = _asks(agent, scope, _intruder(agent, scope, text, values))
    assert row["request_details"]["requests"][0]["state_changing"]
    assert _intruder(agent, scope, text, values[:1]).status_code == 200


def test_it_is_shown_first_among_thousands(agent, scope):  # noqa: F811
    r = _intruder(agent, scope, "GET /§x§ HTTP/1.1\nHost: HOST\nCookie: session=abc\n\n", [f"p{n}" for n in range(900)] + ["logout"])
    row = _asks(agent, scope, r)
    assert "/logout" in json.dumps(row["request_details"]["requests"][0]) and "REQUESTS (1):\n  [1x] GET /logout" in row["what"]


def test_a_payload_from_an_answer_does_not_log_out(agent, scope):  # noqa: F811
    scope.responses[b"GET"] = b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n[logout]"
    text = "GET /?action=§x§ HTTP/1.1\nHost: HOST\n{}\n"
    spec = {"payload_specs": [{"type": "recursive", "regex": r"\[(.*?)\]", "initial": "view", "count": 3}]}
    r = _intruder(agent, scope, text.format("Cookie: session=abc\n"), [], **spec)
    assert r.status_code == 200, r.text
    job = _finished(agent, f"/api/intruder/status/{r.json()['job_id']}")
    assert len(scope.requests) == 1 and "ends the session it carries" in json.dumps(job)
    r = _intruder(agent, scope, text.format(""), [], **spec)           # no session to lose
    _finished(agent, f"/api/intruder/status/{r.json()['job_id']}")
    assert len(scope.requests) == 4
    _jar([], [("session", "JARVALUE")])
    conn = db.connect()
    conn.execute("UPDATE cookie_jar SET path = '/app'")
    conn.close()
    r = _intruder(agent, scope, text.format("").replace("/?", "/app/?"), [], use_jar=True, **spec)
    _finished(agent, f"/api/intruder/status/{r.json()['job_id']}")
    assert len(scope.requests) == 5 and b"JARVALUE" in scope.requests[-1]


@pytest.mark.parametrize("later", [False, True], ids=["in the jar", "put into it by an answer"])
def test_each_payload_from_an_answer_is_judged_with_the_cookies_of_its_own_address(agent, scope, later):  # noqa: F811
    _jar([], [] if later else [("session", "JARVALUE")])
    conn = db.connect()
    conn.execute("UPDATE cookie_jar SET path = '/app'")
    conn.close()
    more = b"Set-Cookie: session=JARVALUE; Path=/app\r\n" if later else b""
    scope.responses[b"GET /home"] = b"HTTP/1.1 200 OK\r\n" + more + b"Content-Length: 12\r\nConnection: close\r\n\r\n[app/logout]"
    r = _intruder(agent, scope, "GET /§x§ HTTP/1.1\nHost: HOST\n\n", [], use_jar=True, payload_specs=[{"type": "recursive", "regex": r"\[(.*?)\]", "initial": "home", "count": 2}])
    assert r.status_code == 200, r.text
    job = _finished(agent, f"/api/intruder/status/{r.json()['job_id']}")
    assert len(scope.requests) == 1 and "ends the session it carries" in json.dumps(job)


def test_a_race_waits(agent, scope):  # noqa: F811
    _asks(agent, scope, agent.post("/api/race/run", json={"host": "127.0.0.1", "port": scope.port, "tls": False, "payloads": ["1", "2"],
                                                          "request": f"POST /account/delete HTTP/1.1\nHost: 127.0.0.1:{scope.port}\nCookie: session=abc\n\nn=§x§"}))


def test_raw_bytes_wait_for_every_request_in_them(agent, scope):  # noqa: F811
    host = f"Host: 127.0.0.1:{scope.port}\r\n"
    both = f"GET / HTTP/1.1\r\n{host}\r\nGET /logout HTTP/1.1\r\n{host}Cookie: session=abc\r\n\r\n"
    for text, status in ((both, 428), (both.replace("Cookie: session=abc\r\n", ""), 200)):
        r = agent.post("/api/raw/send", json={"host": "127.0.0.1", "port": scope.port, "tls": False, "payloads_base64": [base64.b64encode(text.encode()).decode()]})
        assert r.status_code == status, r.text
        if status == 428:
            assert not scope.requests and _card(agent)["categories"] == ["account_change"]


def test_a_redirect_does_not_lead_to_the_logout_page(agent, scope):  # noqa: F811
    scope.responses[b"GET /go"] = b"HTTP/1.1 302 X\r\nLocation: /logout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    call = {"url": scope.origin + "/go", "follow_redirects": True, "headers": [COOKIE]}
    r = agent.post("/api/repeater/send", json=call)
    assert r.status_code == 200 and len(scope.requests) == 1 and "ends the session it carries" in r.text
    assert agent.post("/api/repeater/send", json={**call, "headers": []}).status_code == 200 and len(scope.requests) == 3
    _set_policy(agent, approval={"account_change": "allow"})
    assert agent.post("/api/repeater/send", json=call).status_code == 200 and len(scope.requests) == 5


def _authz(api, **kw):
    return api.post("/api/authz", json={"low_headers": "Cookie: session=low", "unauth": False, **kw})


def _recorded(wire, *paths, method="GET") -> list[int]:
    conn = db.connect()
    try:
        return [db.insert_flow(conn, source="proxy", method=method, scheme="http", host="127.0.0.1", port=wire.port, path=p, url=wire.origin + p, http_version="HTTP/1.1",
                               req_headers=[["Host", f"127.0.0.1:{wire.port}"], COOKIE], req_body=None, status_code=200, reason="OK", resp_headers=[], resp_body=b"ok")
                for p in paths]
    finally:
        conn.close()


def test_an_access_test_waits_and_one_that_skips_writes_leaves_the_logout_out(agent, scope):  # noqa: F811
    page, out = _recorded(scope, "/page", "/logout")
    row = _asks(agent, scope, _authz(agent, flow_ids=[page, out]))
    assert LOGOUT in row["what"]
    r = _authz(agent, flow_ids=[page, out], skip_writes=True)
    assert r.status_code == 200 and r.json()["skipped_writes"] == 1, r.text
    _finished(agent, f"/api/tools/job/{r.json()['job_id']}")
    assert scope.requests and not any(b"/logout" in q for q in scope.requests)


def test_an_access_test_without_a_session_ends_none(agent, scope):  # noqa: F811
    out, = _recorded(scope, "/logout", method="POST")
    r = _authz(agent, flow_ids=[out], low_headers="", unauth=True)
    assert r.status_code == 200, r.text
    _finished(agent, f"/api/tools/job/{r.json()['job_id']}")
    assert [b"session=" in q for q in scope.requests] == [False]


def test_a_logout_recorded_after_the_approval_is_left_out():
    """The engine drops every recorded request with a key that the policy did not see."""
    from blackwall import active
    keys = [agentpolicy.authz_write_key(1, active.Base("GET", "http://app.test" + path, [tuple(COOKIE)], b"")) for path in ("/logout", "/page")]
    assert keys[0] and keys[1] is None


def test_a_replay_of_a_proof_waits(agent, scope, target):  # noqa: F811
    _set_policy(agent, approval={"account_change": "allow"})
    fid, ctl = (_flow(agent, target, "/order/2?action=logout", headers=who) for who in (ALICE, CAROL))
    proof_ = _rm(fid, ctl, SECRET, owner_flow_id=_bob_view(agent, target))
    _set_policy(agent, approval={"account_change": "ask"})
    r = _record(agent, target, [fid], proof_, path="/order/2")
    assert r["proof_result"]["reason"].startswith("verification needs approval ") and not r["proof_result"]["replay_flow_ids"]
    row = _card(agent)
    assert row["tool"] == "verify_finding" and row["categories"] == ["account_change"] and LOGOUT in row["what"]


def test_the_last_look_of_a_script_proof_carries_the_session(agent, scope):  # noqa: F811
    """The page is opened in a browser without a session first, and with the one of its flow when the payload did not run."""
    path = "/change-email?email=%3Cimg%20src%3Dx%20onerror%3Dalert(31337)%3E"

    def proof_(headers) -> dict:
        _set_policy(agent, approval={"account_change": "allow"})
        fid = _flow(agent, scope, path, headers=headers)
        _set_policy(agent, approval={"account_change": "ask"})
        sent = len(scope.requests)
        r = _record(agent, scope, [fid], {"kind": "script_run", "flow_id": fid, "number": 31337}, path="/change-email", vuln_class="reflected xss")
        return r["proof_result"] | {"sent": len(scope.requests) - sent}
    r = proof_([COOKIE])
    assert r["reason"].startswith("verification needs approval ") and not r["sent"]
    row = _card(agent)
    assert row["tool"] == "verify_finding" and row["categories"] == ["account_change"] and EMAIL in row["what"]
    assert not proof_([])["reason"].startswith("verification needs approval")          # no session, no last look


def test_a_crawl_and_a_word_list_wait_when_they_carry_a_session(agent, scope):  # noqa: F811
    def discover():
        return agent.post("/api/target/discover", json={"base_url": scope.origin + "/", "words": ["a", "logout"], "wordlist": "", "robots": False})
    r = discover()
    assert r.status_code == 200
    _finished(agent, f"/api/target/job/{r.json()['job_id']}")
    config.save(dict(config.load(), global_headers=[{"name": "Authorization", "value": "Bearer abc", "enabled": True}]))
    sent = len(scope.requests)
    assert discover().status_code == 428 and len(scope.requests) == sent
    assert _card(agent)["categories"] == ["account_change"]
    page = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 66\r\nConnection: close\r\n\r\n"
            b"<a href='/cikis'>a</a><a href='/?action=signoff'>b</a><a href=/c>c</a>"[:])
    scope.responses[b"GET /start"] = page.replace(b"Length: 66", b"Length: %d" % len(page.partition(b"\r\n\r\n")[2]))
    r = agent.post("/api/target/crawl", json={"start_url": scope.origin + "/start", "max_pages": 9, "max_depth": 1, "robots": False})
    assert r.status_code == 200, r.text
    _finished(agent, f"/api/target/job/{r.json()['job_id']}")
    lines = [q.split(b"\r\n", 1)[0] for q in scope.requests[sent:]]
    assert b"GET /c HTTP/1.1" in lines and not any(b"cikis" in ln or b"signoff" in ln for ln in lines)


@pytest.mark.parametrize("session", [False, True])
def test_the_built_in_word_lists_ask_for_nothing(agent, scope, session):  # noqa: F811
    """... also where every try carries a session: a page that is only opened is no change."""
    from blackwall import target
    for name in target.wordlists():
        m = agentpolicy.facts._engine().AGENT_MODELS["discover_content"].model_validate({"base_url": scope.origin, "wordlist": name, "robots": False})
        facts = agentpolicy.discovery._plan_target("discover_content", m, m.model_dump())[2]
        assert not [f["line"] for f in facts if agentpolicy.account_change(f["found"], (), session)]


@pytest.mark.parametrize("tool", ["browser_open", "browser_nav"])
def test_the_agents_browser_does_not_open_a_logout_page(tool):
    d = agentpolicy.describe(tool, "POST", "/api/browser", "", json.dumps({"name": "a", "url": "http://app.test/logout"}).encode())
    assert d["categories"] == ["account_change"]
    assert agentpolicy.describe(tool, "POST", "/api/browser", "", json.dumps({"name": "a", "url": "http://app.test/account/password"}).encode())["categories"] == []


@pytest.mark.skipif(browser.find_browser() is None, reason="no Chromium/Chrome on this machine")
def test_a_page_that_logs_out_is_held_back(site):
    site.pages["/"] = ("<button onclick=\"fetch('/logout')\">Out</button>", "200 OK", HTML + "Set-Cookie: session=abc; Path=/\r\n")
    d = site.browse(steps=[{"action": "click", "text": "Out"}]).json()
    assert "/logout" not in site.paths()
    assert "pending approval" in next(b["reason"] for b in d["blocked"] if "/logout" in b["url"])
    row = next(a for a in _audit(site.api) if a["tool"] == "page_request" and a["decision"] == "pending")
    assert row["summary"]["account_change"] == [LOGOUT]


def test_the_hunt_says_that_it_will_wait(monkeypatch, capsys):
    monkeypatch.setattr(hunt.cage, "_engine_call", lambda *a: {"approval": {"unsafe_methods": "allow", "account_change": "ask"}})
    hunt._note_approvals("http://127.0.0.1:9", "t")
    assert "log its session out" in capsys.readouterr().err


def test_every_reason_has_its_text_in_both_languages():
    app = (STATIC / "app.js").read_text("utf-8")
    notes = [(re.compile(rx), key) for rx, key in re.findall(r'\[/(\^[^\n]*?\$)/, "(ag\.n\.ac\w+)"\]', app)]
    i18n = (STATIC / "i18n.js").read_text("utf-8")
    for what in (LOGOUT, CLOSE, PASSWORD, EMAIL, PHONE, TWO_STEP, account.UNREAD):
        keys = [key for rx, key in notes if rx.search(what)]
        assert len(keys) == 1 and i18n.count(f'"{keys[0]}"') == 2, what
    assert 'id="ag-account_change"' in (STATIC / "index.html").read_text("utf-8") and '"account_change"]' in app
