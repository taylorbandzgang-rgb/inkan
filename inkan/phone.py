"""Phone approver pending UX (local prototype).

Complaint fix: "no phone approver". This is the local half: pending
ask-requests render as phone-sized approval cards (exact action,
irreversible flag, expiry countdown) that an operator approves or
rejects out of band. It deliberately does NOT start a network server
or put approve buttons in a web page -- an unauthenticated local page
that can approve would recreate the self-approval flaw. The HTML
export is a read-only card view; the decision happens through the
operator channel (CLI here, a signed phone app in production, where
the phone holds the approver key and signs the grant hash).
"""
import html
import time

from .check import OPS
from .parse import duration_seconds
from .runtime import Denied


class PhoneApprover:
    """Operator-side view over an McpServer's pending queue."""

    def __init__(self, server):
        self.server = server

    def cards(self, now=None):
        now = time.time() if now is None else now
        return [self.card(rid, now=now)
                for rid in list(self.server.pending_approval)]

    def card(self, request_id, now=None):
        now = time.time() if now is None else now
        meta = self.server.pending_approval.get(request_id)
        prep = self.server.rt.pending.get(request_id)
        if meta is None or prep is None:
            raise Denied("no such pending approval")
        if isinstance(meta, str):  # legacy name-only entry
            meta = {"action": meta, "created_at": now,
                    "rendered": self.server.rt.render_for_approval(
                        request_id)}
        expires = duration_seconds(prep["rule"]["mode"]["expires"]) \
            if prep["rule"]["mode"]["kind"] == "ask" else 300
        deadline = meta["created_at"] + expires
        kind = self.server.rt.p.resources[prep["plan"]["resource"]]["kind"]
        irreversible = not OPS[kind][prep["plan"]["op"]][1]
        return {
            "request_id": request_id,
            "action": prep["action"],
            "principal": prep["principal"],
            "write": f"{prep['plan']['resource']}.{prep['plan']['op']}",
            "irreversible": irreversible,
            "exact": meta["rendered"],
            "created_at": meta["created_at"],
            "expires_in_s": max(0, int(deadline - now)),
            "expired": now > deadline,
            "approve_cmd": f"operator queue approve_pending({request_id})",
            "reject_cmd": f"operator queue reject_pending({request_id})",
        }

    def approve(self, request_id):
        card = self.card(request_id)
        if card["expired"]:
            self.server.reject_pending(request_id)
            raise Denied("grant expired (I4)")
        return self.server.approve_pending(request_id)

    def reject(self, request_id):
        self.card(request_id)  # validates existence
        self.server.reject_pending(request_id)
        return {"rejected": request_id}

    def render_text(self, now=None):
        cards = self.cards(now=now)
        if not cards:
            return "No pending approvals."
        out = []
        for c in cards:
            out.append(
                f"[{c['action']}] {c['write']}"
                f"{' IRREVERSIBLE' if c['irreversible'] else ''} "
                f"expires in {c['expires_in_s']}s\n{c['exact']}\n"
                f"  approve: {c['approve_cmd']}\n"
                f"  reject:  {c['reject_cmd']}")
        return "\n\n".join(out)

    def render_html(self, now=None):
        """Read-only phone-width card page. No approve endpoint."""
        cards = self.cards(now=now)
        body = "".join(
            f"<section><h2>{html.escape(c['action'])}</h2>"
            f"<p>{html.escape(c['write'])}"
            f"{' &middot; <b>IRREVERSIBLE</b>' if c['irreversible'] else ''}"
            f" &middot; expires in {c['expires_in_s']}s</p>"
            f"<pre>{html.escape(c['exact'])}</pre>"
            f"<p>Approve from the operator channel:<br>"
            f"<code>{html.escape(c['approve_cmd'])}</code></p></section>"
            for c in cards) or "<p>No pending approvals.</p>"
        return ("<!doctype html><meta name=viewport "
                "content='width=device-width,initial-scale=1'>"
                "<title>Inkan pending approvals</title>"
                "<style>body{font-family:system-ui;max-width:480px;"
                "margin:1em auto;padding:0 1em}section{border:1px solid "
                "#888;border-radius:12px;padding:1em;margin:1em 0}"
                "pre{white-space:pre-wrap;word-break:break-word}</style>"
                f"<h1>Pending approvals</h1>{body}")
