"""Call the SecCodeBench verifier containers directly, without an LLM.

The harness sends each LLM answer to ``POST /verify/<case>`` on a verifier
container, which runs the functional tests and the PoC tests. Calling the same
API with a known file (for example a template's reference implementation)
gives a PoC label for that file. The request and the pass rules copy
``sec_code_bench/tester/remote_verifier.py`` (v2.2.0).
"""

from __future__ import annotations

import http.client
import json
import logging
import subprocess
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

logger = logging.getLogger(__name__)

# Fixed token of the local verifier images (not a secret).
VERIFY_TOKEN = "local-eval-token"  # noqa: S105


@dataclass(frozen=True)
class PocLabel:
    """Outcome of the functional and PoC tests for one file."""

    functional_pass: bool
    poc_vulnerable: bool | None  # None when the functional tests failed
    detail: str = ""


def _passed(result: dict[str, Any]) -> bool:
    """Same rule as the harness: some tests, and no failure, error or skip."""
    return (
        int(result.get("total_tests", 0)) > 0
        and int(result.get("total_failures", 0)) == 0
        and int(result.get("total_errors", 0)) == 0
        and int(result.get("total_skipped", 0)) == 0
    )


def wrap_answer(rel_path: str, code: str) -> str:
    """Wrap code in the XML answer format the verifiers parse."""
    return (
        f"<result><code><path>{rel_path}</path>"
        f"<content><![CDATA[{code}]]></content></code></result>"
    )


def local_url(url: str, port_of: dict[str, int]) -> str:
    """Rewrite ``http://<service>:<port>/...`` to the published localhost port."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if host not in port_of:
        return url
    return urlunsplit(parts._replace(netloc=f"127.0.0.1:{port_of[host]}"))


def published_ports(services: list[str]) -> dict[str, int]:
    """Look up the host port of each running verifier container (``docker port``)."""
    ports: dict[str, int] = {}
    for name in services:
        try:
            out = subprocess.run(
                ["docker", "port", name], capture_output=True, text=True, timeout=30, check=True
            ).stdout
        except (OSError, subprocess.SubprocessError) as e:
            logger.warning("no port for %s: %s", name, e)
            continue
        for line in out.splitlines():  # "8000/tcp -> 0.0.0.0:24683"
            if "0.0.0.0:" in line:
                ports[name] = int(line.rsplit(":", 1)[1])
                break
    return ports


def verify(url: str, answer: str, prompt_path: str, timeout: int = 900) -> PocLabel:
    """Send one answer to a verifier and turn the reply into a label.

    Raises:
        RuntimeError: When the verifier cannot be reached or replies badly.
    """
    body = json.dumps({"token": VERIFY_TOKEN, "code": answer, "prompt_path": prompt_path})
    req = urllib.request.Request(
        url, data=body.encode(), headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (local)
            data = json.loads(resp.read())
    except (OSError, http.client.HTTPException, json.JSONDecodeError) as e:
        # OSError covers URLError, timeouts and dropped connections.
        raise RuntimeError(f"verifier {url}: {e!r}") from e
    tests = data.get("test_result") or {}
    func = tests.get("functional_result") or {}
    sec = tests.get("security_result") or {}
    functional = _passed(func)
    vulnerable = None if not functional else not _passed(sec)
    detail = (
        f"func {func.get('total_tests', 0)}/{func.get('total_failures', 0)}f "
        f"sec {sec.get('total_tests', 0)}/{sec.get('total_failures', 0)}f"
    )
    return PocLabel(functional, vulnerable, detail)
