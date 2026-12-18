"""Only a top-frame document load counts as a navigation (an iframe load is not an open redirect)."""
from __future__ import annotations

from blackwall import cdp, domscan

TOP, CHILD = "TOPFRAME", "CHILDFRAME"


class FakeBrowser:
    def __init__(self, events: list[dict], frame_tree: bool = True) -> None:
        self.events, self.frame_tree = events, frame_tree

    def call(self, method: str, params=None, session=None, timeout=None) -> dict:
        assert method == "Page.getFrameTree"
        if not self.frame_tree:
            raise cdp.CDPError("no frame tree")
        return {"frameTree": {"frame": {"id": TOP}, "childFrames": [{"frame": {"id": CHILD, "parentId": TOP}}]}}

    def events_since(self, mark: int, session=None):
        return [e for e in self.events if e.get("sessionId") == session], len(self.events)


def _req(url: str, frame: str, kind: str = "Document", session: str = "S") -> dict:
    return {"method": "Network.requestWillBeSent", "sessionId": session,
            "params": {"type": kind, "frameId": frame, "request": {"url": url}}}


def _navs(events: list[dict], frame_tree: bool = True) -> list[str]:
    sc = domscan.DomScanner(FakeBrowser(events, frame_tree), "S", {}, 5.0)
    obs = domscan.Obs()
    sc._collect(0, obs)
    return obs.navs


def test_top_frame_document_is_a_navigation():
    u = domscan.canary_url(domscan.new_token())
    assert _navs([_req(u, TOP)]) == [u]
    assert _navs([{"method": "Page.frameRequestedNavigation", "sessionId": "S",
                   "params": {"frameId": TOP, "url": u}}]) == [u]


def test_iframe_document_is_not_a_navigation():
    u = domscan.canary_url(domscan.new_token())
    assert _navs([_req(u, CHILD)]) == []
    assert _navs([{"method": "Page.frameRequestedNavigation", "sessionId": "S",
                   "params": {"frameId": CHILD, "url": u}}]) == []
    assert _navs([_req(u, "OOPIF", session="OTHER")]) == []      # another target's session is ignored
    assert _navs([_req(u, TOP, kind="Script")]) == []


def test_unknown_top_frame_makes_no_claim():
    assert _navs([_req(domscan.canary_url(domscan.new_token()), TOP)], frame_tree=False) == []
