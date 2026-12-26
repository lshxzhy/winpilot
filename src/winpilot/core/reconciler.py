"""Local read-only providers. A transport ACK is never evidence of business success."""

import asyncio
from dataclasses import dataclass

from winpilot.web.verify import digest


@dataclass(frozen=True)
class Readback:
    """Keep the validated binding through Service.reconcile's (proof, result) pair."""

    op: str
    snapshot: str
    content: str
    channel: str
    business: str
    proof: str

    def matches(self, row, channel):
        return (self.op, self.snapshot, self.content, self.channel) == (
            row["op"],
            row["snapshot"],
            row["content"],
            channel,
        )


async def unavailable(row):
    return None


class Registry:
    def __init__(self, lab):
        self.providers = dict(lab=lab, web=unavailable, desktop=unavailable)

    def register(self, channel, reader):
        if channel not in self.providers or not callable(reader):
            raise ValueError("READER")
        self.providers[channel] = reader

    async def read(self, channel, row):
        if channel not in self.providers:
            return None
        try:
            proof = await self.providers[channel](dict(row))
            if not isinstance(proof, dict) or any(proof.get(k) != row[k] for k in ("op", "snapshot")):
                return None
            if proof.get("ack") is not True:
                return None
            result = proof.get("business_result", "unknown")
            if result not in ("confirmed", "conflict", "unknown"):
                return None
            if result != "unknown" and (proof.get("content") != row["content"] or not proof.get("evidence")):
                return None
            token = digest(proof)
            if result == "unknown":
                return token, result
            if proof["evidence"] == row.get("receipt"):
                return None
            return token, Readback(proof["op"], proof["snapshot"], proof["content"], channel, result, token)
        except (Exception, asyncio.CancelledError):
            return None
