"""Source labels describe provenance independently of operation permissions."""

from winpilot.contract.content import CONTENT_SOURCES


def check_source(bound, declared):
    if bound not in CONTENT_SOURCES or declared not in CONTENT_SOURCES:
        raise ValueError("TAINT_UNKNOWN")
    return max(bound, declared, key=CONTENT_SOURCES.index)
