import os, json, datetime, uuid, base64
from pathlib import Path
from typing import Any

import gradio as gr
from smolagents import AgentText

class SessionLogger:
    def __init__(self, root_dir: str | Path = "./logs", session_id: str | None = None):
        self.root = Path(root_dir)
        self.root.mkdir(parents=True, exist_ok=True)
        self.session_id = session_id or datetime.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]
        self.dir = self.root / f"session-{self.session_id}"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.step_path = self.dir / "steps.jsonl"
        self.transcript_path = self.dir / "transcript.md"

    def log_step(self, step_log):
        payload = {
            "ts": datetime.datetime.now().isoformat() + "Z",
            "type": "step",
            "llm_output": getattr(step_log, "llm_output", None),
            "tool_calls": getattr(step_log, "tool_calls", None),
            "observations": getattr(step_log, "observations", None),
            "error": str(getattr(step_log, "error", "")) if getattr(step_log, "error", None) else None,
            "input_tokens": getattr(step_log, "input_token_count", None),
            "output_tokens": getattr(step_log, "output_token_count", None),
            "duration_s": getattr(step_log, "duration", None),
            "model": getattr(step_log, "model_name", getattr(step_log, "model", None)),
            "step_index": getattr(step_log, "step_index", None),
        }

        try:
            safe_payload = _to_jsonable(payload)
            with self.step_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(safe_payload, ensure_ascii=False) + "\n")
        except Exception as e:
            print("[Logging] crashed")

    def _as_text(self, x: Any) -> str:
        if AgentText is not None and isinstance(x, AgentText):
            return x.to_string() if hasattr(x, "to_string") else str(x)
        if gr is not None and hasattr(gr, "ChatMessage") and isinstance(x, gr.ChatMessage):
            return str(x.content)
        return str(x)
    
    def log_transcript_chunk(self, text: str):
        s = self._as_text(text)
        s = s.rstrip("\n") + "\n"
        with self.transcript_path.open("a", encoding="utf-8") as f:
            f.write(s)


    def log_final(self, text: str):
        with self.transcript_path.open("a", encoding="utf-8") as f:
            f.write("\n\n## Final Answer\n\n" + text.strip() + "\n")
    
    def _append(self, path, text: str):
        with path.open("a", encoding="utf-8") as f:
            f.write(text.rstrip() + "\n")

    @property
    def agent_thoughts_path(self):
        return self.dir / "agent-thought.md"

    def log_agent_thought(self, text: str):
        self._append(self.agent_thoughts_path, text)

    def log_banner(self, title: str, body: str | None = None):
        lines = []
        box = "─" * 49
        lines.append(f"┌{box} {title} {box}┐")
        if body:
            for line in body.splitlines():
                lines.append(f"│ {line}")
            lines.append("│")
        lines.append(f"└{box}┘")
        self.log_agent_thought("\n".join(lines))

def _to_jsonable(obj: Any, _depth: int = 0, _max_depth: int = 6) -> Any:
    """
    Recursively convert arbitrary objects (ToolCall, Pydantic models, dataclasses, Paths, bytes, sets, etc.)
    into something json-serializable. Keeps it conservative, avoids infinite loops.
    """
    if _depth > _max_depth:
        return f"<max_depth_reached:{type(obj).__name__}>"

    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj

    if isinstance(obj, datetime.datetime):
        return obj.isoformat() + ("Z" if obj.tzinfo is None else "")
    if isinstance(obj, Path):
        return str(obj)

    if isinstance(obj, (bytes, bytearray)):
        try:
            return obj.decode("utf-8")
        except Exception:
            return {"__bytes_b64__": base64.b64encode(bytes(obj)).decode("ascii")}

    if isinstance(obj, BaseException):
        return {"__exception__": type(obj).__name__, "message": str(obj)}

    if isinstance(obj, dict):
        return {str(k): _to_jsonable(v, _depth + 1, _max_depth) for k, v in obj.items()}

    if isinstance(obj, (list, tuple, set)):
        return [_to_jsonable(v, _depth + 1, _max_depth) for v in obj]

    clsname = obj.__class__.__name__
    if clsname.lower() == "toolcall":
        tool_name = getattr(obj, "tool_name", getattr(obj, "name", None))
        arguments = getattr(obj, "arguments", getattr(obj, "args", None))
        call_id = getattr(obj, "id", None)
        call_type = getattr(obj, "type", None)
        return {
            "__tool_call__": True,
            "tool_name": _to_jsonable(tool_name, _depth + 1, _max_depth),
            "arguments": _to_jsonable(arguments, _depth + 1, _max_depth),
            "id": _to_jsonable(call_id, _depth + 1, _max_depth),
            "type": _to_jsonable(call_type, _depth + 1, _max_depth),
        }

    try:
        from dataclasses import is_dataclass, asdict
        if is_dataclass(obj):
            return _to_jsonable(asdict(obj), _depth + 1, _max_depth)
    except Exception:
        pass

    if hasattr(obj, "__dict__"):
        d = {}
        for k, v in vars(obj).items():
            if callable(v):
                continue
            d[str(k)] = _to_jsonable(v, _depth + 1, _max_depth)
        d["__class__"] = clsname
        return d

    return str(obj)