import base64
import re
from pathlib import Path

import gradio as gr
import humanize

import agent
from state import results
from smolagents.agents import ActionStep
from smolagents.types import handle_agent_output_types
from database_constants import TC_DB_FULLNAME_MAP, TC_DB_SHORTNAME_MAP

from logger import SessionLogger
from smolagents import AgentText
# ------------------------------#
# UI constants

DATA_DIR = Path(".") / "data"
MAX_LINES_DISPLAY_SQL = 20

USER_AVATAR_URL = Path(".") / "images" / "user.png"
ASSISTANT_AVATAR_URL =  Path(".") / "images" / "provseek.png"

INTRODUCTION_MESSAGE = """
How can I help you? \n \n

Some example things you can ask me are:
    - Based on the `processes`, `files` and `ip address` used in the privilege escalation attacks, can you tell me if I was attacked? Also, further investigate to get the modifications context and determine if I was attacked?
    - Can you give me the source label for this event  `5338C80F-2428-2415-3146-410000000010`?
    - Can you give me label for this node `284573`?
    - Can you give me information about this source id `658599`?
"""

FURTHER_INVESTIGATION_PROMPT = (
    "If your analysis recommends 'further investigation' or 'forensic investigation', "
    "you MUST call the tool auto_followup_investigation with your current draft as "
    "final_answer_text with the DB '{DB_KEY}' before you produce your final answer."
)

INVESTIGATION_INSTRUCTION = (
            "If your analysis recommends 'further investigation' or 'forensic investigation', "
            "you MUST call the tool auto_followup_investigation with your current draft as "
            "final_answer_text with the DB 'tc3_theia' before you produce your final answer.\n\n"
            "For the TC3 Theia Attack, check only the following postgres databases: theia_e3. "
            "For the TC3 Cadets Attack, check only the following postgres databases: cadets_e3. "
            "For the TC3 Clearscope Attack, check only the following postgres databases: clearscope_e3. "
            "For the TC5 Theia Attack, check only the following postgres databases: theia_e5. "
            "For the TC5 Cadets Attack, check only the following postgres databases: cadets_e5. "
            "For the TC5 Clearscope Attack, check only the following postgres databases: clearscope_e5. "
            "For the OpTC Attack, check only the following postgres databases: optc_051. "
            "Don't use other databases. Only use when needed and if there is no information of "
            "process, files and ip, use RAG to get better context."
        )

# ------------------------------#
# Helpers

def list_pdf_files_in_dir():
    if not DATA_DIR.is_dir():
        return []
    return [f.name for f in DATA_DIR.iterdir() if f.suffix.lower() == ".pdf"]

def embed_pdf(pdf_filename: str):
    full_path = DATA_DIR / pdf_filename
    if not full_path.exists():
        return "File not found."
    with open(full_path, "rb") as f:
        encoded_bytes = base64.b64encode(f.read()).decode("utf-8")
    return f'<embed src="data:application/pdf;base64,{encoded_bytes}" width="100%" height="800px" />'

def show_selected_pdf(pdf_filename: str):
    if not pdf_filename:
        return "No PDF selected."
    return embed_pdf(pdf_filename)

# ------------------------------#

def build_db_string(db_label: str):
    db_values = TC_DB_FULLNAME_MAP[db_label]
    return (
        f"For the {db_label} Attack, check only the following postgres databases: "
        f"{', '.join(db_values)}. Don't use other databases. Only use when needed and if there is no information of process, files and ip, use RAG to get better context: \n"
    )

def format_list_of_rows(rows):
    lines = []
    for row in rows:
        if isinstance(row, (tuple, list)):
            lines.append(" | ".join(map(str, row)))
        else:
            lines.append(str(row))
    return "\n".join(lines)

def format_duration(seconds_like):
    return humanize.precisedelta(float(seconds_like), format="%0.2f")

# ------------------------------#

def _format_step_thought(step_log) -> str:
    """
    Returns a unicode-boxed, terminal-friendly block for a single step.
    """

    model_name = getattr(step_log, "model_name", None) or getattr(step_log, "model", None) or "LLM"
    
    step_idx   = (getattr(step_log, "step_index", 0) or 0) + 1
    tool_calls = getattr(step_log, "tool_calls", None) or []
    llm_output = getattr(step_log, "llm_output", None)
    observations = getattr(step_log, "observations", None)

    top = f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ Step {step_idx} ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    lines = [top]

    if tool_calls:
        for tc in tool_calls:
            tname = tc.get("tool_name") if isinstance(tc, dict) else getattr(tc, "tool_name", "tool")
            targs = tc.get("arguments") if isinstance(tc, dict) else getattr(tc, "arguments", {})
            lines.append("╭──────────────────────────────────────────────────────────────────────────────────────────╮")
            lines.append(f"│ Calling tool: '{tname}' with arguments: {repr(targs)}")
            lines.append("╰──────────────────────────────────────────────────────────────────────────────────────────╯")

    if llm_output:
        lines.append(f"╭─ {model_name} ───────────────────────────────────────────────────────────────────────────╮")
        for ln in str(llm_output).splitlines():
            lines.append(f"│ {ln}")
        lines.append("╰──────────────────────────────────────────────────────────────────────────────────────────╯")

    if observations:
        lines.append("┌─ Tool observations ───────────────────────────────────────────────────────────────────────┐")
        for ln in (observations if isinstance(observations, str) else str(observations)).splitlines():
            lines.append(f"│ {ln}")
        lines.append("└──────────────────────────────────────────────────────────────────────────────────────────┘")

    return "\n".join(lines)

def _coerce_agent_text(x) -> str:
    try:
        if hasattr(x, "to_string"):
            return x.to_string()
        if isinstance(x, AgentText):
            return str(x)
        return str(x)
    except Exception:
        return str(x)

def _should_trigger_followup(final_text: str) -> bool:
    
    if not final_text:
        return False
    
    t = final_text.lower()
    
    triggers = [
        "further forensic investigation is recommended",
        "further forensic investigation is necessary",
        "recommend further investigation",
        "initiate a follow-up investigation",
        "call the tool for further forensic investigation",
        "auto_followup_investigation",
        "Hunt and remove related artifacts",
        "Hunt artifacts",
        "Hunt for related indicator",
        "Hunt"
        
    ]
    return any(k in t for k in triggers)

def _emit_call_and_result(title, cmd, fn):
        """
        Emit a visible 'tool call' message, invoke the tool, then emit its output.
        """
        tool_name = getattr(fn, "name", None) or getattr(fn, "__name__", None) or fn.__class__.__name__

        yield gr.ChatMessage(
            role="assistant",
            content=f"\n```shell\n{title}\ncmd: {cmd}\n```",
            metadata={"title": f"🛠️ Used tool {tool_name}"}
        )

        # Execute the tool
        try:
            out = fn(cmd)
        except Exception as ex:
            out = f"[ERROR] {ex}"

        # Show the output
        yield gr.ChatMessage(
            role="assistant",
            content=f"\n```shell\n{out}\n```",
            metadata={"title": "📝 Execution Logs"}
        )

        return out

def pull_messages_from_step(step_log, model):

    yield gr.ChatMessage(role="assistant", content=f"\n\n ## Step {results.step_num} :\n")
    
    if isinstance(step_log, ActionStep):

        if hasattr(step_log, "llm_output") and step_log.llm_output is not None:
            llm_output = step_log.llm_output.strip()
            
            llm_output = re.sub(r"```\s*<end_code>", "```", llm_output)
            llm_output = re.sub(r"<end_code>\s*```", "```", llm_output)
            llm_output = re.sub(r"```\s*\n\s*<end_code>", "```", llm_output)
            
            llm_output = llm_output.strip() + '\n\n'
            
            yield gr.ChatMessage(role="assistant", content=f"\n```\nshell\n{llm_output}\n```")

        if hasattr(step_log, "tool_calls") and step_log.tool_calls is not None:
            first_tool_call = step_log.tool_calls[0]
            used_code = first_tool_call.name == "python_interpreter"
            parent_id = f"call_{len(step_log.tool_calls)}"

            args = first_tool_call.arguments
            if isinstance(args, dict):
                content = str(args.get("answer", str(args)))
            else:
                content = str(args).strip()

            if used_code:
                content = re.sub(r"```.*?\n", "", content)
                content = re.sub(r"\s*<end_code>\s*", "", content)
                
                content = content.strip()
                
                if not content.startswith("```python"):
                    content = f"\n```shell\n{content}\n```"

            parent_message_tool = gr.ChatMessage(role="assistant", content=f"\n```shell\n{content}\n```", metadata={ "title": f"🛠️ Used tool {first_tool_call.name}", "id": parent_id, "status": "pending",},)
            
            yield parent_message_tool

            if hasattr(step_log, "observations") and step_log.observations and step_log.observations.strip():
                log_content = re.sub(r"^Execution logs:\s*", "", step_log.observations.strip())
                yield gr.ChatMessage(role="assistant", content=f"\n```shell\n{log_content}\n```", metadata={"title": "📝 Execution Logs", "parent_id": parent_id, "status": "done"},)

            if hasattr(step_log, "error") and step_log.error is not None:
                yield gr.ChatMessage(role="assistant", content=str(step_log.error), metadata={"title": "💥 Error", "parent_id": parent_id, "status": "done"},)
            
            parent_message_tool.metadata["status"] = "done"

        elif hasattr(step_log, "error") and step_log.error is not None:
            yield gr.ChatMessage(role="assistant", content=str(step_log.error), metadata={"title": "💥 Error"})

        step_footnote = f"\n\n ## | Step {results.step_num}"
        
        in_toks  = getattr(model, "last_input_token_count")
        out_toks = getattr(model, "last_output_token_count")

        step_footnote += f'| last input token={in_toks} last output token={out_toks}'
        
        if hasattr(step_log, "duration"):
            step_footnote += f" | Duration: {format_duration(step_log.duration)}"
            
        step_footnote = f"""<span style="color: #bbbbc2; font-size: 12px;">{step_footnote}</span> """
        
        yield gr.ChatMessage(role="assistant", content=f"{step_footnote}")
        
        yield gr.ChatMessage(role="assistant", content=" |")
        
        results.incr_step_num()

def _manual_followup_stream(db_key: str, prior_text: str, session_logger):
    """
    Manually executes a visible follow-up:
      1) Extract artifacts from the prior final text
      2) Query Postgres for each artifact (process/file/ip)
      3) Expand edge neighborhoods (source/destination labels)
      4) Resolve node labels (files/processes/IPs) for source/dest nodes
      5) Summarize via create_attack_summary

    Yields **markdown strings** for Gradio Chatbot.
    """

    # --- helpers -------------------------------------------------------------
    def fenced(lang: str, body: str) -> str:
        body = (body or "").replace("```", "``\\`")
        return f"```{lang}\n{body}\n```"

    def _emit_call_and_result_visible(title: str, cmd: str, fn):
        """
        Wrap your existing _emit_call_and_result generator:
        - relay each inner yield as **markdown string** to the UI
        - log each piece
        - return the final text for parsing
        """
        last_text = None
        for inner in _emit_call_and_result(title, cmd, fn):
            
            txt = inner.content if isinstance(inner, gr.ChatMessage) \
                else getattr(inner, "content", str(inner))
            last_text = txt
            
            session_logger.log_transcript_chunk(txt)
            session_logger.log_agent_thought(txt)
            
            yield txt
            
        return last_text
    # ------------------------------------------------------------------------

    # Banner + context
    session_logger.log_transcript_chunk(f"[follow-up] start db={db_key}\n[context] {prior_text[:800]}{'…' if len(prior_text)>800 else ''}")

    yield f"\n\n## 🔎 Auto-follow-up was triggered: parsing artifacts and querying DB.\n## DB: {db_key}\n"

    try:
        edge_lines = results.snapshot()[1]  # edges
        SRC_ID_RE  = re.compile(r"source_id\s*=\s*([a-zA-Z0-9\-]+)")
        SRC_TYP_RE = re.compile(r"source_type\s*=\s*'([^']+)'")
        DST_ID_RE  = re.compile(r"dest_id\s*=\s*([a-zA-Z0-9\-]+)")
        DST_TYP_RE = re.compile(r"dest_type\s*=\s*'([^']+)'")

        def _norm(t: str) -> str:
            return "ip" if t.lower() in {"ip", "netflow"} else t.lower()

        src_by_type = {"file": set(), "process": set(), "ip": set()}
        dst_by_type = {"file": set(), "process": set(), "ip": set()}

        for line in edge_lines:
            s_id  = SRC_ID_RE.search(line)
            s_typ = SRC_TYP_RE.search(line)
            d_id  = DST_ID_RE.search(line)
            d_typ = DST_TYP_RE.search(line)
            if s_id and s_typ:
                src_by_type.setdefault(_norm(s_typ.group(1)), set()).add(s_id.group(1))
            if d_id and d_typ:
                dst_by_type.setdefault(_norm(d_typ.group(1)), set()).add(d_id.group(1))

        def _batch(ids):
            ids = list(ids)
            B = 20
            for i in range(0, len(ids), B):
                yield ",".join(ids[i:i+B])

        # Source nodes
        for csv_ids in _batch(src_by_type.get("file", [])):
            cmd = f"{db_key}:{csv_ids}"
            _ = yield from _emit_call_and_result_visible("Source file labels", cmd, agent.get_file_labels_from_ids)
        for csv_ids in _batch(src_by_type.get("process", [])):
            cmd = f"{db_key}:{csv_ids}"
            _ = yield from _emit_call_and_result_visible("Source process labels", cmd, agent.get_process_labels_from_ids)
        for csv_ids in _batch(src_by_type.get("ip", [])):
            cmd = f"{db_key}:{csv_ids}"
            _ = yield from _emit_call_and_result_visible("Source IP labels", cmd, agent.get_ip_labels_from_ids)

        # Dest nodes
        for csv_ids in _batch(dst_by_type.get("file", [])):
            cmd = f"{db_key}:{csv_ids}"
            _ = yield from _emit_call_and_result_visible("Dest file labels", cmd, agent.get_file_labels_from_ids)
        for csv_ids in _batch(dst_by_type.get("process", [])):
            cmd = f"{db_key}:{csv_ids}"
            _ = yield from _emit_call_and_result_visible("Dest process labels", cmd, agent.get_process_labels_from_ids)
        for csv_ids in _batch(dst_by_type.get("ip", [])):
            cmd = f"{db_key}:{csv_ids}"
            _ = yield from _emit_call_and_result_visible("Dest IP labels", cmd, agent.get_ip_labels_from_ids)
    except Exception as ex:
        yield fenced("shell", f"[follow-up] node-label expansion error: {ex}")

    # Summarize via create_attack_summary
    artifacts, edges, events, _nodes = results.snapshot()
    sec_context = prior_text + "\n".join(list(artifacts) + list(edges) + list(events)) or "(no DB evidence captured)"

    followup_task = (
        "You MUST call the tool auto_followup_investigation with your current draft as final_answer_text then"
        "call the tool `create_attack_summary` with EXACTLY the following context (verbatim between <<< and >>>), "
        "then return ONLY the tool output.\n"
        "<<<\n" + sec_context + "\n>>>"
    )

    last_sum_step = None
    try:
        for step_sum in agent.primary_agent.run(followup_task, stream=True, reset=False):
            session_logger.log_step(step_sum)
            
            try:
                thought_sum = _format_step_thought(step_sum)
            except Exception as _:
                thought_sum = f"[step {getattr(step_sum,'step_index',0)}]"
            session_logger.log_agent_thought(thought_sum)
            
            observations_sum = getattr(step_sum, "observations", None)
            if observations_sum:
                obs_text_sum = observations_sum if isinstance(observations_sum, str) else str(observations_sum)
                ui_obs_sum = "Tool observations:\n" + obs_text_sum
                session_logger.log_transcript_chunk(ui_obs_sum)
            
            for msg in pull_messages_from_step(step_sum, agent.primary_agent.model):
                yield msg
            
            last_sum_step = step_sum
                
    except Exception as ex:
        yield fenced("shell", f"[follow-up] summary tool error: {ex}")
        return

    # Final summary text
    last_sum_answer = handle_agent_output_types(last_sum_step)
    last_sum_text = _coerce_agent_text(last_sum_answer)
    
    yield f"\n\n## Final answer:\n{last_sum_text}\n"
    yield f"[follow-up] done"

def stream_to_gradio(task, reset_agent_memory, additional_args, session_logger):
    
    session_logger.log_banner("New run", INVESTIGATION_INSTRUCTION)

    session_logger.log_agent_thought(
        "You have been provided with these additional arguments, that you can access using the keys "
        "as variables in your python code:\n"
        f"{repr(additional_args)}\n"
    )

    last_step = None
    for step in agent.primary_agent.run(task, stream=True, reset=reset_agent_memory, additional_args=additional_args):
        session_logger.log_step(step)

        try:
            thought = _format_step_thought(step)
        except Exception as _:
            thought = f"[step {getattr(step,'step_index',0)}]"
        session_logger.log_agent_thought(thought)
            
        observations = getattr(step, "observations", None)
        if observations:
            obs_text = observations if isinstance(observations, str) else str(observations)
            ui_obs = "Tool observations:\n" + obs_text
            session_logger.log_transcript_chunk(ui_obs)
        
        for msg in pull_messages_from_step(step, agent.primary_agent.model):
            yield msg
        
        last_step = step
    
    last_answer = handle_agent_output_types(last_step)
    last_text = _coerce_agent_text(last_answer)
    
    yield "\nReached max steps.\n ## Final answer: \n" + last_text

    if _should_trigger_followup(last_text):
        
        yield "\n## Launching forensic follow-up…"
        session_logger.log_transcript_chunk("Launching forensic follow-up…")

        db_key = additional_args.get("db_key", None)

        for rec in _manual_followup_stream(db_key=db_key, prior_text=last_text, session_logger=session_logger):
            yield rec

# ------------------------------#

def interact_with_agent(prompt: str, history: list[dict], db_info_state: str, db_key_state: str):
    # creates ./logs/session-<ts>-<id>/
    session_logger = SessionLogger()
    results.reset_artifacts()
    results.reset_edges()
    results.reset_events()
    results.reset_nodes()
    results.reset_step_num()
    
    combined_msg = f"{db_info_state} {prompt}".strip()
    instruction = FURTHER_INVESTIGATION_PROMPT.replace("{DB_KEY}", db_key_state or "")
    task = f"{instruction}\n\n{combined_msg}"
    
    history = (history or []) + [{"role": "user", "content": prompt}]
    history.append({"role": "assistant", "content": ""})
    
    yield history

    chunks: list[str] = []
    
    for msg in stream_to_gradio(task=task, reset_agent_memory=False, additional_args={"db_key": db_key_state},  session_logger=session_logger):
        
        if isinstance(msg, gr.ChatMessage):
            if msg.role != "assistant":
                continue
            
            content = msg.content
            meta = getattr(msg, "metadata", None)
            
            if isinstance(meta, dict) and "title" in meta:
                content += f"\n\n{meta['title']}"
                
        elif isinstance(msg, str):
            content = msg
        else:
            content = _coerce_agent_text(msg)
        
        session_logger.log_transcript_chunk(content)
        
        chunks.append(content)
        history[-1]["content"] = "".join(chunks)
        
        yield history

    yield history

def update_result_texts():
    
    artifacts, edges, events, _nodes = results.snapshot()
    
    return (
        format_list_of_rows(artifacts),
        format_list_of_rows(edges),
        format_list_of_rows(events),
    )

def user_message_submit(user_message, history, db_info):
    
    if not user_message:
        return gr.update(), history, ""
    
    updated_history = history + [{"role": "user", "content": user_message}]
    combined_msg = f"{db_info} {user_message}"
    
    return "", updated_history, combined_msg

# ------------------------------#
# Gradio app

def build_app():
    with gr.Blocks(
        title="ProvSEEK",
        theme=gr.themes.Glass(primary_hue="slate", secondary_hue="gray"),
        css="""
        .gr-code-code {
            font-family: Consolas, monospace !important;
            font-size: 0.9rem;
        }
        """
    ) as provseek:
        gr.Markdown("## PROVSEEK: LLM-Powered Threat Intelligence Extraction and Detection Framework")

        with gr.Tabs():
            with gr.Tab("Chat"):
                db_info_state = gr.State("")
                db_key_state = gr.State("") 

                db_dropdown = gr.Dropdown(
                    label="Select the database to query:",
                    choices=list(TC_DB_FULLNAME_MAP.keys()),
                    value=list(TC_DB_FULLNAME_MAP.keys())[0],
                )

                chatbot = gr.Chatbot(
                    type="messages",
                    avatar_images=[USER_AVATAR_URL, ASSISTANT_AVATAR_URL],
                    value=[{"role": "assistant", "content": INTRODUCTION_MESSAGE}],
                    show_copy_all_button=True,
                    show_label=False,
                )

                user_msg = gr.Textbox(label="Chat with ProvSEEK: ", placeholder="Enter your message...")
                with gr.Row('compact'):
                    send_btn = gr.Button("Send", variant="primary")
                    clear = gr.ClearButton([db_dropdown, chatbot, user_msg])

            with gr.Tab("Records"):
                gr.Markdown("### ARTIFACT RECORDS")
                artifact_code = gr.Code(
                    value="",
                    language="sql",
                    lines=10,
                    max_lines=MAX_LINES_DISPLAY_SQL,
                )

                gr.Markdown("### RECORDS RELATED TO EDGES")
                edges_code = gr.Code(
                    value="",
                    language="sql",
                    lines=10,
                    max_lines=MAX_LINES_DISPLAY_SQL,
                )

                gr.Markdown("### RECORDS RELATED TO SOURCE ID")
                source_code = gr.Code(
                    value="",
                    language="sql",
                    lines=10,
                    max_lines=MAX_LINES_DISPLAY_SQL,
                )

            with gr.Tab("Threat Report"):
                gr.Markdown("### View Threat Reports")

                pdf_dropdown = gr.Dropdown(
                    label="Available Threat Reports",
                    choices=list_pdf_files_in_dir(),
                    value=None,
                    interactive=True
                )

                pdf_viewer = gr.HTML(label="PDF Viewer")
                pdf_dropdown.change(fn=show_selected_pdf, inputs=[pdf_dropdown], outputs=[pdf_viewer])

        # Actions
        def _clear_click():
            return (gr.update(value=""), [[None, INTRODUCTION_MESSAGE]], 'TC3 Theia')

        def _reset_user_msg():
            return gr.update(value="")

        def _on_db_change(label):
            return build_db_string(label), TC_DB_SHORTNAME_MAP[label]
        
        db_dropdown.change(fn=_on_db_change, 
                           inputs=[db_dropdown],
                           outputs=[db_info_state, db_key_state], 
                           queue=False)
        
        clear.click(fn=_clear_click, 
                    inputs=[], 
                    outputs=[user_msg, chatbot, db_dropdown], 
                    queue=False)

        user_msg.submit(
            fn=interact_with_agent,
            inputs=[user_msg, chatbot, db_info_state, db_key_state],
            outputs=chatbot
        ).then(
            fn=update_result_texts, inputs=[], outputs=[artifact_code, edges_code, source_code]
        ).then(
            fn=_reset_user_msg, inputs=[], outputs=[user_msg]
        )

        send_btn.click(
            fn=interact_with_agent,
            inputs=[user_msg, chatbot, db_info_state, db_key_state],
            outputs=chatbot
        ).then(
            fn=update_result_texts, inputs=[], outputs=[artifact_code, edges_code, source_code]
        ).then(
            fn=_reset_user_msg, inputs=[], outputs=[user_msg]
        )

    return provseek

def main():
    app = build_app()
    app.launch(debug=True, share=True)

if __name__ == "__main__":
    main()