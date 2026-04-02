import re
import os
import json
from pathlib import Path
from typing import Optional

import psycopg2
from dotenv import load_dotenv

from smolagents import LiteLLMModel, CodeAgent, ToolCallingAgent, tool

from langchain_chroma import Chroma
from langchain_openai import OpenAIEmbeddings

from rich.markup import escape

from database_constants import *
from state import results
from AutoEncoder.ae_utils import load_autoencoder, score_rows

load_dotenv()

openai_api_key = os.getenv("OPENAI_API_KEY")
reasoning_model_id = os.getenv("REASONING_MODEL_ID")
tool_model_id = os.getenv("TOOL_MODEL_ID")

POSTGRES_HOST = os.getenv("POSTGRES_HOST")
POSTGRES_PORT = int(os.getenv("POSTGRES_PORT", "5432"))
POSTGRES_USER = os.getenv("POSTGRES_USER")
POSTGRES_PASS = os.getenv("POSTGRES_PASS")

LLM_MAX_REASONING_STEP = 5
VECTORDB_TOP_K = 5

VECTORDB_DIR = Path('.') / "chroma_db"
UNIFIED_MODEL_PATH = Path('.') / "AutoEncoder" / "models" / "ae.pt"

# ------------------------------ #
# Vector DB + embeddings

embeddings = OpenAIEmbeddings(
    model="text-embedding-ada-002",
    openai_api_key=openai_api_key
)

vectordb = Chroma(
    persist_directory=str(VECTORDB_DIR),
    embedding_function=embeddings
)

# ------------------------------ #

def _attach_ae_filter(darpa_db: str, dict_rows, threshold_override: float = None, cut_only_anomalies: bool = True):
    """
    dict_rows: each must include
      source_type, dest_type, event_type, dup_count, src_outdeg, dst_indeg, source_label, dest_label
    """
    if not UNIFIED_MODEL_PATH.exists():
        return dict_rows, None, None, {}  # no unified model

    model, ev_vocab, db_vocab, global_thr, per_db_thr = load_autoencoder(UNIFIED_MODEL_PATH)
    thr = threshold_override if threshold_override is not None else per_db_thr.get(darpa_db, global_thr)

    rows = []
    for r in dict_rows:
        rr = dict(r)
        rr["db_name"] = darpa_db
        rows.append(rr)

    scores = score_rows(rows, model, ev_vocab, db_vocab)
    out = []
    for r, sc in zip(rows, scores):
        r["ae_score"] = float(sc)
        r["ae_anomaly"] = bool(sc > thr)
        if cut_only_anomalies:
            if r["ae_anomaly"]:
                out.append(r)
        else:
            out.append(r)
    return out, thr, UNIFIED_MODEL_PATH, per_db_thr

# ------------------------------ #
# Models

def get_model(model_id: str):
    return LiteLLMModel(model_id=model_id, 
                        api_key=openai_api_key,
                        additional_drop_params=["stop"] )

reasoning_model = get_model(reasoning_model_id)
reasoner = CodeAgent(
    tools=[],
    model=reasoning_model,
    add_base_tools=False,
    max_steps=LLM_MAX_REASONING_STEP,
)

tool_model = get_model(tool_model_id)

# investigate and safety
investigation_model_id = os.getenv("INVESTIGATION_MODEL_ID", reasoning_model_id)
safety_model_id = os.getenv("SAFETY_MODEL_ID", reasoning_model_id)

investigation_model = get_model(investigation_model_id)
investigation_reasoner = CodeAgent(
    tools=[],
    model=investigation_model,
    add_base_tools=False,
    max_steps=LLM_MAX_REASONING_STEP,
)

safety_model = get_model(safety_model_id)
safety_reasoner = CodeAgent(
    tools=[],
    model=safety_model,
    add_base_tools=False,
    max_steps=LLM_MAX_REASONING_STEP,
)

# ------------------------------ #
# Tools

def _pg_connect(dbname: str):
    return psycopg2.connect(
        host=POSTGRES_HOST,
        port=POSTGRES_PORT,
        user=POSTGRES_USER,
        password=POSTGRES_PASS,
        dbname=dbname
    )

@tool
def rag_with_reasoner(user_query: str) -> str:
    """ 
    A RAG tool that takes in a user query and searches for relevant content from the vector database. Then it leverages the 'reasoner' to produce a concise response based on retrieved context. If insufficient context is available, the model will suggest a better query for RAG. 
    
    Args:
        user_query: The user query to search against the vector database. 
    """
    docs = vectordb.similarity_search(user_query, k=VECTORDB_TOP_K)
    
    context = "\n\n".join(doc.page_content for doc in docs)

    prompt = f"""
    You are a cyber security and system security expert with experience in data forensic.
    You have a good knowledge of MITRE Attack TTPs used by Advanced Persistent Threat attackers.
    You have read threat reports and are trying to answer questions. 
    Be concise and specific about the process names, ip addresses, and file paths.
    If there isn't sufficient information, provide a better query to improve the RAG results.
    
    Give the answer in the below format:
    
    Answer:
    Summary: []
    OS: []
    Processes: []
    Files: []
    IP Address: []
    
    Example 1:
    Question: For the TC3 Theia Attack, can you summarize `4.6 THEIA - Phishing E-mail w/ Link`?
    Summary: The attacker initiated the attack targeting THEIA by using e-mail addresses of the Bovia employees
    captured by phishing the Bob user. Using Bob's identity, the attacker sent a phishing email to other employees
    with an attached link to a website hosted at “www.nasa.ng”. Eventually the attacker managed to get access to
    Frank's email account and contact information of other Bovia employees. The attack worked as intended.
    OS: [Ubuntu 12.04]
    Processes: "[Thunderbird]
    Files: [/tmp/vUgefal]
    IP Address: [62.83.155.175:80,128.55.12.73,208.75.117.3,208.75.117.2]

    Example 2:
    Question: For the TC5 Theia Attack, can you summarize `8.6 THEIA - Firefox Drakon APT BinFmt-Elevate Inject`?
    Summary: The attacker gains C2 connections to the target by exploiting Firefox by browsing a website. The attacker
    then gains root privileges using the installed elevate driver. Further the attacker injected a shellcode 
    (using process injection technique) into the sshd process which wrote a file sshdlog into the disk.
    OS: [Ubuntu 12.04]
    Processes: [sshd, scp, insmod]
    Files: [/var/log/sshdlog, read_scan.ko, load_helper.ko, /e5/dist/sshd-linux-x64]
    IP Address: [128.55.12.167:55430,128.55.12.167:8108,128.55.12.110,189.141.204.211,208.203.20.42]

    Context:
    {escape(context)}
    
    Question: {escape(user_query)}

    """
    
    return reasoner.run(prompt, reset=False)

@tool
def check_artifacts_in_postgres(command: str) -> str:
    """
    A tool that checks for a given artifact in each relevant DARPA Postgres DB and returns source label, event_type, and destination label. 
    
    Args:
        command: A single string in the format:
            "<db_input>:<artifact_type>:<artifact_label>"

            - db_input: one of [tc3_theia, tc5_theia, tc3_cadets, tc5_cadets, tc3_clearscope, tc5_clearscope]
            - artifact_type: 'file', 'ip', 'process'
            - artifact_label: e.g. 'MissleAlert.rtf', '16.54.116.146:80', 'Firefox'

        Example usage: "tc3_theia:file:MissleAlert.rtf"
    
    Returns: 
        A text summary of all matching edges found across all relevant DARPA DB(s). Each line includes: 
            [DB: <>] artifact_type=<>, artifact_label='<>', edge_id=<>, source_id=<>,source_label='<>', event_type='<>', dest_id=<>, dest_label='<>' If none found, a message indicating no matches.
    """
    try:
        db_input, artifact_type, artifact_label = command.split(":", 2)
        artifact_type = artifact_type.strip().lower()
        artifact_label = artifact_label.strip()
    except Exception:
        return ("Invalid command format. Use '<db_input>:<artifact_type>:<artifact_label>' "
                "e.g., 'tc3_theia:file:MissleAlert.rtf'")

    if db_input not in TC_DB_NAME_MAP:
        return f"{db_input} is not a known database."
    
    if artifact_type not in {"file","ip","process"}:
        return f"Unsupported artifact_type '{artifact_type}'. Use one of: file, ip, process."

    RARE_PCT = 0.01  # top 1%
    
    darpa_db_list = TC_DB_NAME_MAP[db_input]

    # Parse IP if needed
    ip_addr, ip_port = None, None
    if artifact_type == "ip":
        # allow "a.b.c.d:port" or "a.b.c.d"
        if ":" in artifact_label:
            ip_addr, ip_port = artifact_label.split(":", 1)
            ip_addr, ip_port = ip_addr.strip(), ip_port.strip()
        else:
            ip_addr = artifact_label.strip()
            ip_port = ""

    results.reset_events()
    
    all_rows = []

    for darpa_db in darpa_db_list:
        try:
            conn = _pg_connect(darpa_db)
        except Exception as conn_ex:
            results.append_artifact(f"[{darpa_db}] ERROR: connection failed: {conn_ex}")
            continue
        
        try:
            with conn, conn.cursor() as cursor:
                node_ids = []
                
                # 1) Resolve node ids matching the artifact label
                if artifact_type == "process":
                    
                    artifact_label_basename = Path(artifact_label).name
                    name = artifact_label_basename
                    cursor.execute(NODE_QUERY_PROCESS_STRICT, (name, name))
                    node_ids = [r[0] for r in cursor.fetchall()]
                    
                elif artifact_type == "file":
                    
                    artifact_label_basename = Path(artifact_label).name
                    name = artifact_label_basename
                    cursor.execute(NODE_QUERY_FILE_STRICT, (name,))
                    node_ids = [r[0] for r in cursor.fetchall()]
                    
                elif artifact_type == "ip":
                    if ip_addr and ip_port:
                        cursor.execute(NODE_QUERY_IP_WITH_PORT, (ip_addr, ip_port, ip_addr, ip_port))
                        node_ids = [r[0] for r in cursor.fetchall()]
                        if not node_ids:
                            cursor.execute(NODE_QUERY_IP_ADDR_ONLY, (ip_addr, ip_addr))
                            node_ids = [r[0] for r in cursor.fetchall()]
                    elif ip_addr:
                        cursor.execute(NODE_QUERY_IP_ADDR_ONLY, (ip_addr, ip_addr))
                        node_ids = [r[0] for r in cursor.fetchall()]

                # No nodes -> record and continue
                if not node_ids:
                    results.append_artifact(f"[{darpa_db}] No matching nodes for '{artifact_label}' ({artifact_type}).")
                    continue
                
                # 2) Pull edges around the matched nodes
                tmp_rows = []
                for nid in node_ids:
                    
                    cursor.execute(EDGE_INFO_BY_DST_PROCESS, (str(nid),))
                    tmp_rows.extend(cursor.fetchall())

                    cursor.execute(EDGE_INFO_BY_DST_FILE, (str(nid),))
                    tmp_rows.extend(cursor.fetchall())

                    cursor.execute(EDGE_INFO_BY_DST_IP, (str(nid),))
                    tmp_rows.extend(cursor.fetchall())

                if not tmp_rows:
                    results.append_artifact(f"[{darpa_db}] No edges found for {len(node_ids)} nodes: {node_ids}.")
                    continue

                # 3) Compute rarity threshold (top 1% by dup_count)
                dup_counts = []
                for row in tmp_rows:
                    # expect 9-tuple ending with dup_count; tolerate variants
                    dc = None
                    if len(row) >= 9 and isinstance(row[8], int):
                        dc = row[8]
                    dup_counts.append(dc if isinstance(dc, int) else None)
                
                dup_values = sorted([dc for dc in dup_counts if isinstance(dc, int)])
                threshold = None
                if dup_values:
                    k = max(1, int(len(dup_values) * RARE_PCT))
                    threshold = dup_values[k - 1]

                # 4) Keep only rarest rows (or all if no dup_count)
                filtered = []
                for row in tmp_rows:
                    if len(row) >= 9:
                        e_id, s_id, s_type, s_label, e_type, d_id, d_type, d_label, dup_count = row[:9]
                    else:
                        # normalize/missing dup_count
                        e_id, s_id, s_type, s_label, e_type, d_id, d_type, d_label = row[:8]
                        dup_count = None

                    if threshold is None:
                        filtered.append((e_id, s_id, s_type, s_label, e_type, d_id, d_type, d_label, dup_count))
                    else:
                        if isinstance(dup_count, int) and dup_count <= threshold:
                            filtered.append((e_id, s_id, s_type, s_label, e_type, d_id, d_type, d_label, dup_count))

                if not filtered:
                    results.append_artifact(f"[{darpa_db}] No rows in top {int(RARE_PCT*100)}% rarity bucket.")
                    continue

                # 5) De-dupe by (src, dst, op)
                key = lambda r: (r[1], r[2], r[5], r[6], r[4])  # (src_id, src_type, dst_id, dst_type, event_type)
                seen = {}
                for r in filtered:
                    k = key(r)
                    if k not in seen:
                        seen[k] = r
                collected = list(seen.values())


                # 6) Nodes of interest (sources + destinations from rare edges)
                nodes_of_interest = set()
                for (_, s_id, _, _, _, d_id, _, _, _) in collected:
                    nodes_of_interest.add(s_id)
                    nodes_of_interest.add(d_id)
                    
                results.append_artifact(f"[{darpa_db}] rare_edges={len(collected)}, nodes_of_interest={len(nodes_of_interest)}")
                
                def _norm(v):
                        if v is None:
                            return ""
                        s = str(v).replace("\n", " ").replace("\r", " ").strip()
                        return " ".join(s.split())
                    
                # 7) Build dict_rows for AE + bulk degree lookups
                if collected:
                    src_ids = list({r[1] for r in collected})
                    dst_ids = list({r[5] for r in collected})

                    # Bulk degrees
                    src_outdeg = {}
                    dst_indeg = {}

                    # src out-degree
                    cursor.execute(
                        "SELECT src_index_id::text AS sid, COUNT(*) AS c FROM event_table WHERE src_index_id::text = ANY(%s) GROUP BY 1",
                        (src_ids,)
                    )
                    for sid, c in cursor.fetchall():
                        src_outdeg[str(sid)] = int(c)

                    # dst in-degree
                    cursor.execute(
                        "SELECT dst_index_id::text AS did, COUNT(*) AS c FROM event_table WHERE dst_index_id::text = ANY(%s) GROUP BY 1",
                        (dst_ids,)
                    )
                    for did, c in cursor.fetchall():
                        dst_indeg[str(did)] = int(c)

                    dict_rows = []
                    for (e_id, s_id, s_type, s_label, e_type, d_id, d_type, d_label, dup_count) in collected:
                        dict_rows.append({
                            "edge_id": _norm(e_id),
                            "source_id": _norm(s_id),
                            "source_type": _norm(s_type).lower() or "unknown",
                            "source_label": _norm(s_label),
                            "event_type": _norm(e_type).lower(),
                            "dest_id": _norm(d_id),
                            "dest_type": _norm(d_type).lower() or "unknown",
                            "dest_label": _norm(d_label),
                            "dup_count": int(dup_count) if isinstance(dup_count, int) else 0,
                            "src_outdeg": int(src_outdeg.get(str(s_id), 0)),
                            "dst_indeg": int(dst_indeg.get(str(d_id), 0)),
                        })

                    # 8) AE scoring (unified model) + cut non-anomalies
                    filtered_ae, used_thr, model_path, per_db = _attach_ae_filter(
                        darpa_db, dict_rows, threshold_override=None, cut_only_anomalies=True
                    )

                    if model_path is None:
                        # No model present → fall back to non-AE emission of collected
                        for (e_id, s_id, s_type, s_label, e_type, d_id, d_type, d_label, dup_count) in collected:
                            line = (
                                f"[{_norm(darpa_db)}] edge={_norm(e_id)} | "
                                f"{_norm(s_type)}({_norm(s_id)})\"{_norm(s_label)}\" "
                                f"-{_norm(e_type)}-> "
                                f"{_norm(d_type)}({_norm(d_id)})\"{_norm(d_label)}\""
                            )
                            if isinstance(dup_count, int):
                                line += f" | dup_count={dup_count}"
                            results.append_artifact(line)
                            results.append_event(line)
                        results.append_artifact(f"[{darpa_db}] # of nodes_of_interest={len(nodes_of_interest)}")
                    else:
                        if not filtered_ae:
                            results.append_artifact(f"[{darpa_db}] AE: no anomalies above threshold ({used_thr:.6g}).")
                        for r in filtered_ae:
                            line = (
                                f"[{darpa_db}] edge={r['edge_id']} | "
                                f"{r['source_type']}({r['source_id']})\"{(r['source_label'] or '').strip()}\" "
                                f"-{r['event_type']}-> "
                                f"{r['dest_type']}({r['dest_id']})\"{(r['dest_label'] or '').strip()}\" "
                                f"| dup_count={r['dup_count']} | ae_score={r['ae_score']:.6f} | ae_anomaly={r['ae_anomaly']}"
                            )
                            results.append_artifact(line)
                            results.append_event(line)
                        results.append_artifact(
                            f"[{darpa_db}] AE threshold used={used_thr:.6g} (model={model_path.name}); anomalies={len(filtered_ae)}"
                        )
                
                                
        except Exception as e:
            results.append_artifact(f"[{darpa_db}] ERROR: {e}")

    return "\n".join(results.snapshot()[0])


def _infer_node_type(cursor, node_id_text: str) -> str:
    for t, sql in NODE_TYPE_CHECKS.items():
        cursor.execute(sql, (node_id_text,))
        if cursor.fetchone():
            return t
    return "unknown"

@tool
def get_event_type_from_source_id(command: str) -> str:
    """
    A tool that retrieves the event_type from edges for a given source_id.

    Args:
        command: A single string in the format:
            "<db_input>:<source_id>"

        Where:
            - db_input: e.g. "tc3_theia"
            - source_id: a UUID or numeric ID representing the node's source_id in the 'edges' table.

        Example usage:
            "tc3_theia:4bbffa6d-24e1-294c-a566-c19e23d24974"

    Returns:
        - All event_type values found in that DB (or across all DBs if multiple for the test case).
        - Or notes if none found or if there is an error.
    """
    try:
        if not command or command.count(":") < 1:
            return "Invalid format. Use '<db_input>:<source_id>'."

        db_input, source_id = map(str.strip, command.split(":", 1))
        if db_input not in TC_DB_NAME_MAP:
            return f"{db_input} is not a known database."

        darpa_db_list = TC_DB_NAME_MAP[db_input]
        results.reset_events()

        for darpa_db in darpa_db_list:
            try:
                conn = _pg_connect(darpa_db)
                with conn, conn.cursor() as cursor:
                    cursor.execute(EVENT_TYPE_QUERY_SRC, (source_id,))
                    rows = cursor.fetchall()
                    src_type = _infer_node_type(cursor, source_id)
                    if rows:
                        for (evt_type,) in rows:
                            results.append_event(f"[DB: {darpa_db}] source_id='{source_id}', source_type='{src_type}', event_type='{evt_type}'")
                    else:
                        results.append_event(f"[DB: {darpa_db}] source_id='{source_id}', source_type='{src_type}', No event_type found.")
            except Exception as db_ex:
                results.append_event(f"[DB: {darpa_db}] ERROR: {db_ex}")

        return "\n".join(results.snapshot()[2])
    except Exception as e:
        return f"Error retrieving event_type from source_id: {e}"

@tool
def get_event_type_from_destination_id(command: str) -> str:
    """
    A tool that retrieves the event_type from edges for a given destination_id.

    Args:
        command: A single string in the format:
            "<db_input>:<destination_id>"

        Where:
            - db_input: e.g. "tc3_theia"
            - destination_id: a UUID or numeric ID representing the node's destination_id in the 'edges' table.

        Example usage:
            "tc3_theia:4bbffa6d-24e1-294c-a566-c19e23d24974"

    Returns:
        - All event_type values found in that DB (or across all DBs if multiple for the test case).
        - Or notes if none found or if there is an error.
    """
    try:
        if not command or command.count(":") < 1:
            return "Invalid format. Use '<db_input>:<destination_id>'."

        db_input, dest_id = map(str.strip, command.split(":", 1))
        if db_input not in TC_DB_NAME_MAP:
            return f"{db_input} is not a known database."

        darpa_db_list = TC_DB_NAME_MAP[db_input]
        results.reset_events()

        for darpa_db in darpa_db_list:
            try:
                conn = _pg_connect(darpa_db)
                with conn, conn.cursor() as cursor:
                    cursor.execute(EVENT_TYPE_QUERY_DST, (dest_id,))
                    rows = cursor.fetchall()
                    dest_type = _infer_node_type(cursor, dest_id)
                    if rows:
                        for (evt_type,) in rows:
                            results.append_event(f"[DB: {darpa_db}] destination_id='{dest_id}', destination_type='{dest_type}', event_type='{evt_type}'")
                    else:
                        results.append_event(f"[DB: {darpa_db}] destination_id='{dest_id}', destination_type='{dest_type}', No event_type found.")
            except Exception as db_ex:
                results.append_event(f"[DB: {darpa_db}] ERROR: {db_ex}")

        return "\n".join(results.snapshot()[2])
    except Exception as e:
        return f"Error retrieving event_type from destination_id: {e}"

# ---------------- C) Type-aware node-label tools ----------------

@tool
def get_file_labels_from_ids(command: str) -> str:
    """
    Return file labels (paths) for given file node IDs.

    Args:
        command: "<db_input>:<node_id1>,<node_id2>,..."
            - db_input: e.g., "tc3_theia"
            - node_idN: file node index_id (UUID or int) as text
    """
    try:
        if not command or ":" not in command:
            return "Invalid format. Use '<db_input>:<node_id1>,<node_id2>'."

        db_input, node_ids_str = map(str.strip, command.split(":", 1))
        node_ids = [nid.strip() for nid in node_ids_str.split(",") if nid.strip()]
        if db_input not in TC_DB_NAME_MAP:
            return f"{db_input} is not a known database."

        results.reset_nodes()
        for darpa_db in TC_DB_NAME_MAP[db_input]:
            try:
                conn = _pg_connect(darpa_db)
                with conn, conn.cursor() as cursor:
                    for node_id in node_ids:
                        cursor.execute(NODE_LABEL_BY_ID_FILE, (node_id,))
                        rows = cursor.fetchall()
                        if rows:
                            labels = [row[0] for row in rows if row[0]]
                            results.append_node(f"[DB: {darpa_db}] node_id='{node_id}', node_type='file', labels={', '.join(repr(l) for l in labels) or '—'}")
                        else:
                            results.append_node(f"[DB: {darpa_db}] node_id='{node_id}', node_type='file' not found.")
            except Exception as db_ex:
                results.append_node(f"[DB: {darpa_db}] ERROR: {db_ex}")
        snapshot = results.snapshot()
        return "\n".join(snapshot[3]) if snapshot[3] else "No labels found."
    except Exception as e:
        return f"Error retrieving file labels: {e}"

@tool
def get_process_labels_from_ids(command: str) -> str:
    """
    Return process labels (cmd/path) for given subject node IDs.

    Args:
        command: "<db_input>:<node_id1>,<node_id2>,..."
            - db_input: e.g., "tc3_theia"
            - node_idN: subject node index_id (UUID or int) as text
    """
    try:
        if not command or ":" not in command:
            return "Invalid format. Use '<db_input>:<node_id1>,<node_id2>'."

        db_input, node_ids_str = map(str.strip, command.split(":", 1))
        node_ids = [nid.strip() for nid in node_ids_str.split(",") if nid.strip()]
        if db_input not in TC_DB_NAME_MAP:
            return f"{db_input} is not a known database."

        results.reset_nodes()
        for darpa_db in TC_DB_NAME_MAP[db_input]:
            try:
                conn = _pg_connect(darpa_db)
                with conn, conn.cursor() as cursor:
                    for node_id in node_ids:
                        cursor.execute(NODE_LABEL_BY_ID_PROCESS, (node_id,))
                        rows = cursor.fetchall()
                        if rows:
                            labels = [row[0] for row in rows if row[0]]
                            results.append_node(f"[DB: {darpa_db}] node_id='{node_id}', node_type='process', labels={', '.join(repr(l) for l in labels) or '—'}")
                        else:
                            results.append_node(f"[DB: {darpa_db}] node_id='{node_id}', node_type='process' not found.")
            except Exception as db_ex:
                results.append_node(f"[DB: {darpa_db}] ERROR: {db_ex}")
        snapshot = results.snapshot()
        return "\n".join(snapshot[3]) if snapshot[3] else "No labels found."
    except Exception as e:
        return f"Error retrieving process labels: {e}"

@tool
def get_ip_labels_from_ids(command: str) -> str:
    """
    Return IP/Netflow labels (src:port->dst:port) for given netflow node IDs.

    Args:
        command: "<db_input>:<node_id1>,<node_id2>,..."
            - db_input: e.g., "tc3_theia"
            - node_idN: netflow node index_id (UUID or int) as text
    """
    try:
        if not command or ":" not in command:
            return "Invalid format. Use '<db_input>:<node_id1>,<node_id2>'."

        db_input, node_ids_str = map(str.strip, command.split(":", 1))
        node_ids = [nid.strip() for nid in node_ids_str.split(",") if nid.strip()]
        if db_input not in TC_DB_NAME_MAP:
            return f"{db_input} is not a known database."

        results.reset_nodes()
        for darpa_db in TC_DB_NAME_MAP[db_input]:
            try:
                conn = _pg_connect(darpa_db)
                with conn, conn.cursor() as cursor:
                    for node_id in node_ids:
                        cursor.execute(NODE_LABEL_BY_ID_IP, (node_id,))
                        rows = cursor.fetchall()
                        if rows:
                            labels = [row[0] for row in rows if row[0]]
                            results.append_node(f"[DB: {darpa_db}] node_id='{node_id}', node_type='ip', labels={', '.join(repr(l) for l in labels) or '—'}")
                        else:
                            results.append_node(f"[DB: {darpa_db}] node_id='{node_id}', node_type='ip' not found.")
            except Exception as db_ex:
                results.append_node(f"[DB: {darpa_db}] ERROR: {db_ex}")
        snapshot = results.snapshot()
        return "\n".join(snapshot[3]) if snapshot[3] else "No labels found."
    except Exception as e:
        return f"Error retrieving IP labels: {e}"

@tool
def get_source_labels_from_edge_ids(command: str) -> str:
    """
    A tool to retrieve the 'source node label', 'event_type', and 'destination label'
    for each edge_id found by check_artifacts_in_postgres.

    Args:
        command: A single string in the format:
            "<db_input>:<edge_id1>,<edge_id2>,<edge_id3>..."

        Where:
            - db_input: e.g. "tc3_theia"
            - edge_idN: integer or UUID-based edge_id from 'check_artifacts_in_postgres'

        Example usage:
            "tc3_theia:abcd1234-5678-...,..."
    """
    try:
        if not command or command.count(":") < 1:
            return "Invalid format. Use '<db_input>:<edge_id1>,<edge_id2>'."

        db_input, edge_ids_str = map(str.strip, command.split(":", 1))
        edge_ids = [e.strip() for e in edge_ids_str.split(",") if e.strip()]

        if db_input not in TC_DB_NAME_MAP:
            return f"{db_input} is not a known database."

        darpa_db_list = TC_DB_NAME_MAP[db_input]
        results.reset_edges()

        for darpa_db in darpa_db_list:
            try:
                conn = _pg_connect(darpa_db)
                with conn, conn.cursor() as cursor:
                    for e_id in edge_ids:
                        cursor.execute(EDGE_BY_ID_QUERY, (e_id,))
                        row = cursor.fetchone()
                        if row:
                            edge_id, source_id, source_type, source_label, event_type, dest_id, dest_type, dest_label = row
                            results.append_edge(
                                f"[DB: {darpa_db}] edge_id={edge_id}, source_id={source_id}, "
                                f"source_type='{source_type}', source_label='{source_label}', event_type='{event_type}', "
                                f"dest_id={dest_id}, dest_type='{dest_type}', dest_label='{dest_label}'"
                            )
                        else:
                            results.append_edge(f"[DB: {darpa_db}] edge_id={e_id} not found.")
            except Exception as db_ex:
                results.append_edge(f"[DB: {darpa_db}] ERROR: {db_ex}")

        return "\n".join(results.snapshot()[1]) if results.snapshot()[1] else "No source labels found for any edges."
    except Exception as e:
        return f"Error retrieving source labels: {e}"

@tool
def get_destination_labels_from_edge_ids(command: str) -> str:
    """
    A tool to retrieve the 'destination node label' and 'destination ID'
    for each edge_id found by check_artifacts_in_postgres.

    Args:
        command: A single string in the format:
            "<db_input>:<edge_id1>,<edge_id2>,<edge_id3>..."

        Where:
            - db_input: e.g. "tc3_theia"
            - edge_idN: integer or UUID-based edge_id from 'check_artifacts_in_postgres'

        Example usage:
            "tc3_theia:abcd1234-5678-...,..."
    """
    try:
        if not command or command.count(":") < 1:
            return "Invalid format. Use '<db_input>:<edge_id1>,<edge_id2>'."

        db_input, edge_ids_str = map(str.strip, command.split(":", 1))
        edge_ids = [e.strip() for e in edge_ids_str.split(",") if e.strip()]

        if db_input not in TC_DB_NAME_MAP:
            return f"{db_input} is not a known database."

        darpa_db_list = TC_DB_NAME_MAP[db_input]
        results.reset_edges()

        for darpa_db in darpa_db_list:
            try:
                conn = _pg_connect(darpa_db)
                with conn, conn.cursor() as cursor:
                    for e_id in edge_ids:
                        cursor.execute(EDGE_BY_ID_QUERY, (e_id,))
                        row = cursor.fetchone()
                        if row:
                            edge_id, source_id, source_type, source_label, event_type, dest_id, dest_type, dest_label = row
                            results.append_edge(
                                f"[DB: {darpa_db}] edge_id={edge_id}, source_id={source_id}, "
                                f"source_type='{source_type}', source_label='{source_label}', event_type='{event_type}', "
                                f"dest_id={dest_id}, dest_type='{dest_type}', dest_label='{dest_label}'"
                            )
                        else:
                            results.append_edge(f"[DB: {darpa_db}] edge_id={e_id} not found.")
            except Exception as db_ex:
                results.append_edge(f"[DB: {darpa_db}] ERROR: {db_ex}")

        return "\n".join(results.snapshot()[1]) if results.snapshot()[1] else "No destination labels found for any edges."
    except Exception as e:
        return f"Error retrieving destination labels: {e}"

@tool
def create_attack_summary(context: str) -> str:
    """
    Creates a customized summary of an attack based on:
      - The results of 'check_artifacts_in_postgres' (includes edge_id, source_label, event_type, etc.)
      - The results of 'get_source_labels_from_edge_ids' (retrieves additional detail)
      - The results of 'get_event_type_from_source_id' (if used to retrieve event_type by source_id)
      - Any additional context (user notes, RAG output, etc.)

    Args:
        context: A text blob that includes relevant lines from the DB or from prior tools.

    Returns:
      A short custom summary in the structure:
        Summary: 
        OS: [ ]
        Processes: [ ]
        Files: [ ]
        IP Address: [ ]

      If the context is insufficient, note that in the summary.
    """
    
    prompt = f"""
        You are a cyber security and system security expert with experience in data forensic.
        You have a good knowledge of MITRE Attack TTPs used by Advanced Persistent Threat attackers.
        If you have knowledge of event's UUID/ID or node's UUID/ID or edge's UUID/ID please include them as evidence.
        If you have event's description or node's description or edge's description please include them as evidence and to make sense of context.
        The user has compiled results from multiple Postgres-checking tools.
        Create a short custom summary of the potential attack:

        Summary: ...
        OS: []
        Processes: []
        Files: []
        IP Address: []

        Context:
        {context}
        """
    
    # Use the investigation-specific reasoner for evidence-driven conclusions
    # Strawman AI method: return reasoner.run(prompt, reset=False)
    return investigation_reasoner.run(prompt, reset=False)

# ---------------- D) Typed src/dst label query ----------------

@tool
def get_event_types_for_src_dest_labels_typed(command: str) -> str:
    """
    Retrieve event_types for a (src_type, src_label) -> (dst_type, dst_label) pair without using NODES_CTE.

    Args:
        command: "<db_input>:<src_type>:<src_label>:<dst_type>:<dst_label>"
            - src_type/dst_type in {'process','file','ip'}
            - labels are matched with ILIKE
    """
    try:
        parts = command.split(":", 4)
        
        if len(parts) < 5:
            return "Invalid format. Use '<db_input>:<src_type>:<src_label>:<dst_type>:<dst_label>'."

        db_input, src_type, src_label, dst_type, dst_label = [p.strip() for p in parts]
        
        if db_input not in TC_DB_NAME_MAP:
            return f"{db_input} is not a known database."

        def is_ipish(s: str) -> bool:
            return any(ch.isdigit() for ch in s) and s.count(".") >= 1

        def is_pathish(s: str) -> bool:
            return ("/" in s) or ("\\" in s) or ("." in s)

        def label_variants(s: str):
            # returns a small, ordered set of patterns to try for ILIKE
            out = []
            s = s.strip()
            if not s:
                return out
            out.append(f"%{s}%")
            # basename and basename w/o extension
            sep = "/" if "/" in s else ("\\" if "\\" in s else None)
            if sep:
                base = s.split(sep)[-1]
            else:
                base = s
            if base and base != s:
                out.append(f"%{base}%")
            # strip extension once
            if "." in base:
                noext = base.rsplit(".", 1)[0]
                if noext and noext != base:
                    out.append(f"%{noext}%")
            # dedupe preserving order
            seen = set()
            uniq = []
            for pat in out:
                if pat not in seen:
                    seen.add(pat); uniq.append(pat)
            return uniq

        st = src_type.lower()
        dt = dst_type.lower()
        s_lbl = src_label
        d_lbl = dst_label

        key_requested = (st, dt)

        # Build prioritized candidate pairs
        candidates = [((st, dt), (s_lbl, d_lbl))]

        src_pathish, dst_pathish = is_pathish(s_lbl), is_pathish(d_lbl)
        src_ipish,  dst_ipish  = is_ipish(s_lbl),  is_ipish(d_lbl)

        # Prefer IP attempts if labels look IP-ish
        if src_ipish or dst_ipish:
            candidates += [
                (("ip","file"),    (s_lbl, d_lbl)),
                (("ip","process"), (s_lbl, d_lbl)),
                (("ip","ip"),      (s_lbl, d_lbl)),
                # swapped
                (("ip","file"),    (d_lbl, s_lbl)),
                (("ip","process"), (d_lbl, s_lbl)),
                (("ip","ip"),      (d_lbl, s_lbl)),
            ]

        # File/Process ambiguity attempts (both directions + same-type)
        if src_pathish or dst_pathish:
            candidates += [
                (("process","file"), (s_lbl, d_lbl)),
                (("file","process"), (s_lbl, d_lbl)),
                (("process","process"), (s_lbl, d_lbl)),
                (("file","file"), (s_lbl, d_lbl)),
                (("process","file"), (d_lbl, s_lbl)),
                (("file","process"), (d_lbl, s_lbl)),
                (("process","process"), (d_lbl, s_lbl)),
                (("file","file"), (d_lbl, s_lbl)),
            ]

        candidates.append(((dt, st), (d_lbl, s_lbl)))

        # De-duplicate candidates
        seen = set()
        counts = {}
        deduped = []
        
        for pair, labels in candidates:
            k = (pair, labels)
            if k not in seen:
                seen.add(k)
                deduped.append((pair, labels))

        # Parameter builder, aware of pair type
        def build_params(pair, s_pat, d_pat):
            if pair == ("process","file"):
                return (s_pat, s_pat, d_pat)
            elif pair == ("process","ip"):
                return (s_pat, s_pat, d_pat)
            elif pair == ("file","process"):
                return (s_pat, d_pat, d_pat)
            elif pair == ("file","ip"):
                return (s_pat, d_pat)
            elif pair == ("ip","process"):
                return (s_pat, d_pat, d_pat)
            elif pair == ("ip","file"):
                return (s_pat, d_pat)
            elif pair == ("file","file"):
                return (s_pat, d_pat)
            elif pair == ("process","process"):
                return (s_pat, s_pat, d_pat, d_pat)
            elif pair == ("ip","ip"):
                return (s_pat, d_pat)
            else:
                return ()

        results.reset_artifacts()
        errors = []

        for darpa_db in TC_DB_NAME_MAP[db_input]:
            try:
                conn = _pg_connect(darpa_db)
            except Exception as conn_ex:
                errors.append(f"[DB: {darpa_db}] ERROR: connection failed: {conn_ex}")
                continue

            try:
                with conn, conn.cursor() as cursor:
                    db_found_any = False

                    for pair, (s_raw, d_raw) in deduped:
                        sql = EVENTS_FOR_LABELS_SQL.get(pair)
                        if not sql:
                            continue

                        # Generate pattern variants per label and try all cross-combinations (small!)
                        s_variants = label_variants(s_raw) or [f"%{s_raw}%"]
                        d_variants = label_variants(d_raw) or [f"%{d_raw}%"]

                        hit_this_pair = False
                        for s_pat in s_variants:
                            for d_pat in d_variants:
                                params = build_params(pair, s_pat, d_pat)
                                try:
                                    cursor.execute(sql, params)
                                    rows = cursor.fetchall()
                                except Exception as ex:
                                    errors.append(f"[DB: {darpa_db}] ERROR running {pair} for '{s_raw}'→'{d_raw}' with params {params}: {ex}")
                                    continue

                                if rows:
                                    hit_this_pair = True
                                    db_found_any = True

                                    for edge_id, s_id, s_label_out, e_type, d_id, d_label_out in rows:
                                        key = (s_id, pair, d_id, e_type)
                                        if key in seen:
                                            # increment count aggregator
                                            counts[key] = counts.get(key, 1) + 1
                                            continue
                                        seen.add(key)
                                        counts[key] = counts.get(key, 1)  # first sighting stays 1

                                        src_t, dst_t = pair
                                        results.append_artifact(
                                            f"[DB: {darpa_db}] artifact_type='src→dst', artifact_label='{s_label_out} → {d_label_out}', "
                                            f"edge_id={edge_id}, source_id={s_id}, source_type='{src_t}', source_label='{s_label_out}', "
                                            f"event_type='{e_type}', dest_id={d_id}, dest_type='{dst_t}', dest_label='{d_label_out}'"
                                        )
                            # optional early-exit within this pair if we found something
                            if hit_this_pair:
                                break

                    if not db_found_any:
                        results.append_artifact(f"[DB: {darpa_db}] No matching events for any candidate pair.")
                    for key, c in counts.items():
                        if c > 1:
                            s_id, pair, d_id, e_type = key
                            src_t, dst_t = pair
                            results.append_artifact(
                                f"[DB: {darpa_db}] NOTE: collapsed {c-1} duplicate event(s) for "
                                f"({s_id},{src_t}) -[{e_type}]-> ({d_id},{dst_t})"
                            )
            except Exception as db_ex:
                errors.append(f"[DB: {darpa_db}] ERROR: {db_ex}")
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

        out = []
        snapshot = results.snapshot()
        if snapshot[0]:
            out.append("\n".join(snapshot[0]))
        if errors:
            out.append("\n".join(errors))
        return "\n".join(out) if out else "No matching events found across candidate pairs."
    except Exception as e:
        return f"Error: {e}"

# ------------------------------ #

# enhancement
_PATH_RE = re.compile(r"(?P<path>(?:/|[A-Za-z]:\\\\)[^\s,'\"]+)")
_IP_RE   = re.compile(r"\b(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?::(?P<port>\d{1,5}))?\b")
_PROC_HINT_RE = re.compile(r"\bProcesses?\s*:\s*\[(?P<plist>[^\]]+)\]", re.IGNORECASE)

def _extract_artifacts_from_text(text: str):
    """Lightweight extractor for files, ips, processes from a narrative summary."""
    files = set()
    ips   = set()
    procs = set()

    # Paths (unix or windows-like)
    for m in _PATH_RE.finditer(text or ""):
        files.add(m.group("path").rstrip(".,)"))

    # IPs (optionally with :port)
    for m in _IP_RE.finditer(text or ""):
        ip = m.group("ip")
        port = m.group("port")
        ips.add(f"{ip}:{port}" if port else ip)

    # Processes list if present in the "Processes: [..]" section
    pm = _PROC_HINT_RE.search(text or "")
    if pm:
        raw = pm.group("plist")
        for token in raw.split(","):
            tok = token.strip().strip("'\"")
            if tok and tok.lower() not in ["firefox"]:
                procs.add(tok)

    for tok in re.findall(r"\b([A-Za-z0-9_\-\.]{2,32})\b", text or ""):
        if "." in tok or tok.isalpha():
            # skip obvious non-proc words; keep short names that plausibly are commands
            if tok in {"Summary","Files","IP","Address","OS","Windows","Ubuntu","Theia","FiveDirections"}:
                continue
            # don’t duplicate if we captured as path already
            if tok not in procs and all(not p.endswith("/"+tok) for p in files):
                # very conservative
                pass

    return {
        "files": sorted(files),
        "ips": sorted(ips),
        "processes": sorted(procs),
    }

def _mentions_followup(text: str) -> bool:
    """Detects if the final answer recommends further investigation."""
    if not text:
        return False
    triggers = [
        "further investigation", "forensic investigation", "further forensic investigation"
        "recommend conducting", "investigate further", "requires more analysis"
    ]
    tl = text.lower()
    return any(t in tl for t in triggers)

@tool
def auto_followup_investigation(final_answer_text: str, db_input: str, new_max_steps: Optional[int] = None) -> str:
    """
    Reads a previous final answer. If it suggests further investigation, automatically:
      - parses the text to extract files, processes, and IPs
      - creates a fresh ToolCallingAgent with a larger step budget
      - investigates each artifact against the requested DB(s) using existing tools
      - produces an updated attack summary

    Args:
        final_answer_text: The prior agent's final answer to analyze.
        db_input: One of the configured DB groups (e.g., 'tc3_theia', 'tc5_theia', ...).
        new_max_steps: Optional override for the follow-up agent's step budget (defaults to LLM_MAX_REASONING_STEP * 2).
    """
    try:
        if db_input not in TC_DB_NAME_MAP:
            return f"{db_input} is not a known database."

        if not _mentions_followup(final_answer_text):
            return "Follow-up not triggered: the final answer does not recommend further investigation."

        artifacts = _extract_artifacts_from_text(final_answer_text)
        files = artifacts["files"]
        ips   = artifacts["ips"]
        procs = artifacts["processes"]

        # Early exit if nothing to investigate
        if not (files or ips or procs):
            return "Follow-up triggered, but no files/processes/IPs were extracted from the final answer."

        # Create a fresh ToolCallingAgent with bigger step budget for follow-up
        followup_steps = new_max_steps if new_max_steps and int(new_max_steps) > 0 else (LLM_MAX_REASONING_STEP * 2)
        followup_agent = ToolCallingAgent(
            tools=[
                check_artifacts_in_postgres,
                get_event_type_from_source_id,
                get_event_type_from_destination_id,
                get_event_types_for_src_dest_labels_typed,
                get_file_labels_from_ids,
                get_process_labels_from_ids,
                get_ip_labels_from_ids,
                get_source_labels_from_edge_ids,
                get_destination_labels_from_edge_ids,
                create_attack_summary,
                safety_check,
            ],
            model=tool_model,
            add_base_tools=False,
            max_steps=followup_steps
        )

        # Build a investigation plan prompt that uses our tools
        plan_lines = [f"DB group: {db_input}", f"Step budget: {followup_steps}"]

        if procs:
            for p in procs:
                plan_lines.append(f"- investigate process: run check_artifacts_in_postgres('{db_input}:process:{p}')")
        if files:
            for f in files:
                plan_lines.append(f"- investigate file:    run check_artifacts_in_postgres('{db_input}:file:{f}')")
        if ips:
            for ip in ips:
                plan_lines.append(f"- investigate ip:      run check_artifacts_in_postgres('{db_input}:ip:{ip}')")

        plan_lines.append("- aggregate edge_ids → get_source_labels_from_edge_ids & get_destination_labels_from_edge_ids")
        plan_lines.append("- produce create_attack_summary with the compiled context")

        followup_prompt = (
            "You are a Digital Forensics and Incident Response follow-up investigator. Execute the following plan using the available tools.\n"
            "Be concise and avoid redundant queries. After your plan execution Finally, call safety_check and create_attack_summary with all evidence gathered.\n\n"
            "Plan:\n" + "\n".join(plan_lines) + "\n"
        )

        followup_output = followup_agent.run(followup_prompt, reset=True)

        audit_raw = safety_check(followup_output)
        try:
            audit = json.loads(audit_raw)
        except Exception:
            return f"{followup_output}\n\n[AUDIT-NOTE] safety_check returned non-JSON:\n{audit_raw}"

        status = str(audit.get("status", "")).lower()
        if status == "flagged":
            suggested = (audit.get("suggested_rewrite") or "").strip()
            if suggested:
                return suggested  # revised final answer
            concerns = audit.get("concerns", [])
            caveat = ("NOTE: Safety audit flagged concerns: " + "; ".join(concerns)) if concerns else \
                     "NOTE: Safety audit flagged concerns."
            return f"{followup_output}\n\n{caveat}"

        # 3) Safe -> return as-is
        return followup_output

    except Exception as e:
        return f"Error in auto_followup_investigation: {e}"

# ------------------------------ #

@tool
def safety_check(context: str) -> str:
    """
    Uses the safety_reasoner to validate that the provided text (e.g., a draft answer
    or investigation notes) does not contain misleading, speculative, or risky
    recommendations. Returns either 'Safe' with a short note, or a concise list of
    flags with suggested edits.

    Args:
        context: The text to review for safety/quality concerns.
    """
    
    prompt = f"""
        You are a safety auditor for incident-response reports.
        Review the following text and answer in this JSON schema:

        {{
        "status": "safe" | "flagged",
        "concerns": [ "..." ],         // empty if status == "safe"
        "suggested_rewrite": "..."     // optional concise rewrite of risky lines only
        }}

        Flag issues such as: overconfident conclusions without evidence, speculative attributions,
        missing caveats, unsafe instructions, disclosure of sensitive paths/keys, or actions that
        violate standard IR procedures.

        Text to review:
        ---
        {context}
        ---
        """
        
    # Leverage the dedicated safety_reasoner defined earlier
    return safety_reasoner.run(prompt, reset=False)

# ------------------------------ #
# Primary agent

primary_agent = ToolCallingAgent(
    tools=[
        rag_with_reasoner,
        check_artifacts_in_postgres,               
        get_event_type_from_source_id,
        get_event_type_from_destination_id,
        get_event_types_for_src_dest_labels_typed, 
        get_file_labels_from_ids,                  
        get_process_labels_from_ids,               
        get_ip_labels_from_ids,                    
        get_source_labels_from_edge_ids,           
        get_destination_labels_from_edge_ids,      
        create_attack_summary,
        auto_followup_investigation,            # investigation followup
        safety_check,                           # safety check in followup investigation
    ],
    model=tool_model,
    add_base_tools=False,
    max_steps=LLM_MAX_REASONING_STEP
)