"""Pull every scannable text out of a /v1/messages body, remembering where each came
from so redacted versions can be written back in place. Tool results and plain-text
documents are scanned like typed text. Images, PDFs, tool_use inputs (the model's own
output, echoed back) and unknown block types are skipped."""

from dataclasses import dataclass


@dataclass
class TextRef:
    path: tuple  # key path into the body, e.g. ("messages", 0, "content", 1, "text")
    text: str


# Blocks that carry text the caller is sending in, nested under "content".
_NESTED = {"tool_result", "mcp_tool_result", "search_result"}


def _from_content(content, path: tuple) -> list[TextRef]:
    """Texts in a content value: a plain string, or a list of content blocks."""
    if isinstance(content, str):
        return [TextRef(path, content)]
    if not isinstance(content, list):
        return []
    refs: list[TextRef] = []
    for i, block in enumerate(content):
        if not isinstance(block, dict):
            continue
        kind, here = block.get("type"), path + (i,)
        if kind == "text" and isinstance(block.get("text"), str):
            refs.append(TextRef(here + ("text",), block["text"]))
        elif kind in _NESTED:
            refs += _from_content(block.get("content"), here + ("content",))
        elif kind == "document" and isinstance(block.get("source"), dict):
            source = block["source"]
            if source.get("type") == "text" and isinstance(source.get("data"), str):
                refs.append(TextRef(here + ("source", "data"), source["data"]))
            elif source.get("type") == "content":
                refs += _from_content(source.get("content"), here + ("source", "content"))
    return refs


def extract_texts(body: dict) -> list[TextRef]:
    refs = _from_content(body.get("system"), ("system",))
    messages = body.get("messages")
    for i, msg in enumerate(messages if isinstance(messages, list) else []):
        if isinstance(msg, dict):
            refs += _from_content(msg.get("content"), ("messages", i, "content"))
    return refs


def apply_texts(body: dict, refs: list[TextRef], new_texts: list[str]) -> dict:
    """Write (possibly redacted) texts back into the body at their original paths."""
    for ref, new in zip(refs, new_texts):
        node = body
        for key in ref.path[:-1]:
            node = node[key]
        node[ref.path[-1]] = new
    return body
