"""The limits of a proof (times, sizes, counts), the proof kinds and the exceptions the other modules raise."""
from __future__ import annotations

KINDS = ("replay_marker", "oast", "timing", "differential", "state_change", "smuggling", "file_read", "script_run")
TOTAL_CAP_S = 60.0          # all replays of one verification (timing: see cap_for)
SMUGGLING_CAP_S = 240.0     # smuggling: it waits for the server to give its normal answers again
SMUGGLING_RETEST_CAP_S = 130.0      # ... in a retest, which holds the request open (the MCP client waits 150 s)
SCRIPT_CAP_S = 130.0        # script_run: up to five looks at a page in a browser (a retest holds the request open too)
REQUEST_TIMEOUT_S = 15.0    # one replay (timing: 2 d + 5)
OAST_WAIT_S = 20.0
MIN_MARKER = 6
MAX_MARKER = 300
MIN_DELAY_S = 1.0
MAX_DELAY_S = 8.0
CONTROL_TRIES = 2           # the control of a timing proof: sent once more when it waits, one slow answer may be chance
MAX_BODY = 2_000_000        # response bytes looked at for a marker
MAX_FINDINGS_PER_TOKEN = 100
MAX_VERIFICATIONS = 3       # replaying verifications per finding (the record counts as the first), agents only
MAX_PARALLEL_ENGINE = 4
MAX_RETESTS = 3             # replaying retests per finding for an agent (a human is not limited)
MAX_RETEST_HISTORY = 50     # retest entries kept per finding (oldest dropped)
REFLECTION_CHARS = "<>\"'"


class ProofError(ValueError):
    """The proof (or the finding) is malformed: HTTP 400 with this reason."""


class NoControl(ProofError):
    """A timing proof whose delay is a bare number and that has no control of its own (all recorded before one was asked for)."""


class Stop(Exception):
    """A replay could not run (time cap, ...): the finding stays a candidate with this reason."""


class Busy(Exception):
    """Too many verifications are running (per token / engine-wide)."""
