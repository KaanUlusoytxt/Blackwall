"""Which engine endpoints an agent may call, and as which tool. What is not in the table is refused."""
from __future__ import annotations

import re
from typing import Optional

# (method, path regex, tool name, quiet). Anything not listed is refused for agents.
# "quiet" calls (polling, health checks) are audited only when they are blocked.
_ROUTES: list[tuple[str, "re.Pattern[str]", str, bool]] = [
    (m, re.compile("^" + p + "$"), tool, quiet) for m, p, tool, quiet in [
        ("GET", r"/api/flows", "get_history", False),
        ("GET", r"/api/flows/\d+", "get_flow", False),
        ("GET", r"/api/coverage", "get_coverage", False),
        ("GET", r"/api/ws/flows", "get_ws_messages", False),
        ("GET", r"/api/ws/flows/[\w-]+/messages", "get_ws_messages", False),
        ("GET", r"/api/scope", "scope_read", True),
        ("POST", r"/api/repeater/send", "send_request", False),
        ("POST", r"/api/intruder/start", "run_intruder", False),
        ("GET", r"/api/intruder/status/[\w-]+", "intruder_status", True),
        ("GET", r"/api/intruder/result/[\w-]+/\d+", "intruder_result", True),
        ("POST", r"/api/intruder/cancel/[\w-]+", "intruder_cancel", False),
        ("POST", r"/api/authz", "run_authz", False),
        ("GET", r"/api/tools/job/[\w-]+", "job_status", True),
        ("POST", r"/api/tools/job/[\w-]+/cancel", "job_cancel", False),
        ("POST", r"/api/decoder/run", "decode", False),
        ("POST", r"/api/jwt/decode", "jwt_decode", False),
        ("POST", r"/api/jwt/sign", "jwt_sign", False),
        ("POST", r"/api/serialized/read", "serialized_read", False),
        ("POST", r"/api/serialized/build", "serialized_build", False),
        ("POST", r"/api/poc/exploit-server", "exploit_server", False),
        ("GET", r"/api/oast/status", "check_oast", False),
        ("GET", r"/api/oast/interaction/\d+", "check_oast", False),
        ("GET", r"/api/agent-browser", "browser_list", False),
        ("POST", r"/api/agent-browser/(open|nav|eval|click|type|key|screenshot|text|forget|close)", "browser", False),
        ("POST", r"/api/agent/browse", "browse_page", False),
        ("POST", r"/api/recon/subdomains", "find_subdomains", False),
        ("GET", r"/api/recon/subdomains/[\w-]+", "job_status", True),
        ("POST", r"/api/recon/probe", "probe_hosts", False),
        ("GET", r"/api/recon/probe/[\w-]+", "job_status", True),
        ("POST", r"/api/recon/probe/[\w-]+/cancel", "job_cancel", False),
        ("POST", r"/api/race/run", "race_run", False),
        ("POST", r"/api/raw/send", "raw_send", False),         # (/api/raw/jobs/...: a person's repeated sends only)
        ("GET", r"/api/agent/status", "get_agent_status", True),
        ("POST", r"/api/agent/findings", "record_finding", False),
        ("GET", r"/api/agent/findings", "list_findings", True),
        ("POST", r"/api/agent/findings/\d+/verify", "verify_finding", False),
        ("POST", r"/api/agent/findings/\d+/retest", "retest_finding", False),
        ("POST", r"/api/agent/goal", "goal_check", False),
        ("GET", r"/api/sitemap", "get_sitemap", False),
        ("GET", r"/api/target/wordlists", "target_wordlists", True),
        ("POST", r"/api/target/crawl", "crawl", False),
        ("POST", r"/api/target/discover", "discover_content", False),
        ("GET", r"/api/target/job/[\w-]+", "target_job", True),
        ("POST", r"/api/target/job/[\w-]+/cancel", "target_job_cancel", False),
    ]
]
_CANCEL_ID = re.compile(r"^/api/(?:intruder/cancel/([\w-]+)|tools/job/([\w-]+)/cancel|recon/probe/([\w-]+)/cancel"
                        r"|target/job/([\w-]+)/cancel)$")
# Which routes start a background job (for max_concurrent_jobs) and where its id is returned.
_JOB_TOOLS = {"run_intruder": "intruder", "run_authz": "tool", "probe_hosts": "tool"}
_JOB_TOOLS.update({"crawl": "target", "discover_content": "target"})
_JOB_TOOLS["browse_page"] = "page"  # the same: a browser runs for the time of the call
_JOB_TOOLS["raw_send"] = "raw"      # no job with an id: it takes one of the places while the call runs (it can wait long)
# Crawl / content discovery jobs (``/api/target/job/<id>``): an agent reads and cancels only its own.
_TARGET_JOB_ID = re.compile(r"^/api/target/job/([\w-]+)(?:/cancel)?$")
# The other job reads (Intruder status / results, tool jobs: authz, probe, subdomains): only its own, too.
_READ_JOB_ID = re.compile(r"^/api/(?:intruder/(?:status|result)/([\w-]+)(?:/\d+)?|tools/job/([\w-]+)"
                          r"|recon/(?:subdomains|probe)/([\w-]+))$")
_READ_JOB_TOOLS = ("job_status", "intruder_status", "intruder_result")


def route(method: str, path: str) -> Optional[tuple[str, bool]]:
    """(tool name, quiet) for an endpoint agents may call, else None."""
    path = path.rstrip("/") or "/"
    for m, rx, tool, quiet in _ROUTES:
        if m == method.upper() and rx.fullmatch(path):     # fullmatch: "$" alone also accepts a trailing "\n"
            if tool == "browser":
                tool = "browser_" + path.rsplit("/", 1)[-1]
            return tool, quiet
    return None
