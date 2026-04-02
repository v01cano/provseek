# Mapping from short identifier to the actual DARPA DB(s)
TC_DB_NAME_MAP = {
    'tc3_theia': [
        'theia_e3',
        ],
    'tc5_theia': [
        'theia_e5',
        ],
    'tc3_cadets': [
        'cadets_e3',
        ],
    'tc5_cadets': [
        'cadets_e5',
        ],
    'tc3_clearscope': [
        'clearscope_e3',
        ],
    'tc5_clearscope': [
        'clearscope_e5',
        ],
    'optc': [
        'optc_051',
        'optc_201',
        'optc_501',
        ],
}

TC_DB_SHORTNAME_MAP = {
        "TC3 Theia": "tc3_theia",
        "TC5 Theia": "tc5_theia",
        "TC3 Cadets": "tc3_cadets",
        "TC5 Cadets": "tc5_cadets",
        "TC3 Clearscope": "tc3_clearscope",
        "TC5 Clearscope": "tc5_clearscope",
        "OpTC": "optc",
    }

TC_DB_FULLNAME_MAP = {
    'TC3 Theia': [
        'theia_e3',
    ],
    'TC5 Theia': [
        'theia_e5',
    ],
    'TC3 Cadets': [
        'cadets_e3',
    ],
    'TC5 Cadets': [
        'cadets_e5',
    ],
    'TC3 Clearscope': [
        'clearscope_e3',
    ],
    'TC5 Clearscope': [
        'clearscope_e5',
    ],
    'OpTC': [
        'optc_051',
        'optc_201',
        'optc_501',
    ],
}

NODE_TYPE_CHECKS = {
    "process": "SELECT 1 FROM subject_node_table WHERE index_id::text = %s LIMIT 1;",
    "file":    "SELECT 1 FROM file_node_table    WHERE index_id::text = %s LIMIT 1;",
    "ip":      "SELECT 1 FROM netflow_node_table WHERE index_id::text = %s LIMIT 1;",
}

# Type-specific node label fetchers
# get_file_labels_from_ids
NODE_LABEL_BY_ID_FILE = """
SELECT f.path AS label
FROM file_node_table f
WHERE f.index_id::text = %s
"""

# get_process_labels_from_ids
NODE_LABEL_BY_ID_PROCESS = """
SELECT COALESCE(NULLIF(s.cmd,''), NULLIF(s.path,'')) AS label
FROM subject_node_table s
WHERE s.index_id::text = %s
"""
# get_ip_labels_from_ids
NODE_LABEL_BY_ID_IP = """
SELECT (n.src_addr || COALESCE(':'||NULLIF(n.src_port, ''), '') || '->' ||
        n.dst_addr || COALESCE(':'||NULLIF(n.dst_port, ''), '')) AS label
FROM netflow_node_table n
WHERE n.index_id::text = %s
"""

# Get event type (operation) from src id (index_id)
# get_event_type_from_source_id
EVENT_TYPE_QUERY_SRC = """
    SELECT DISTINCT operation
    FROM event_table
    WHERE src_index_id::text = %s
"""

# Get event type (operation) from dst id (index_id)
# get_event_type_from_destination_id
EVENT_TYPE_QUERY_DST = """
    SELECT DISTINCT operation
    FROM event_table
    WHERE dst_index_id::text = %s
"""

# edge-by-id
# get_source_labels_from_edge_ids
# get_destination_labels_from_edge_ids
EDGE_BY_ID_QUERY = f"""
SELECT DISTINCT
  e.event_uuid AS id,
  e.src_index_id::text AS source_id,
  CASE
    WHEN s.index_id    IS NOT NULL THEN 'process'
    WHEN fsrc.index_id IS NOT NULL THEN 'file'
    WHEN nsrc.index_id IS NOT NULL THEN 'ip'
    ELSE 'unknown'
  END AS source_type,
  COALESCE(
    NULLIF(s.cmd,''), NULLIF(s.path,''),
    fsrc.path,
    (nsrc.src_addr || COALESCE(':'||NULLIF(nsrc.src_port, ''), '') || '->' ||
     nsrc.dst_addr || COALESCE(':'||NULLIF(nsrc.dst_port, ''), ''))
  ) AS source_label,
  e.operation AS event_type,
  e.dst_index_id::text AS destination_id,
  CASE
    WHEN s2.index_id   IS NOT NULL THEN 'process'
    WHEN f2.index_id   IS NOT NULL THEN 'file'
    WHEN n2.index_id   IS NOT NULL THEN 'ip'
    ELSE 'unknown'
  END AS dest_type,
  COALESCE(
    NULLIF(s2.cmd,''), NULLIF(s2.path,''),
    f2.path,
    (n2.src_addr || COALESCE(':'||NULLIF(n2.src_port, ''), '') || '->' ||
     n2.dst_addr || COALESCE(':'||NULLIF(n2.dst_port, ''), ''))
  ) AS dest_label
FROM event_table e
LEFT JOIN subject_node_table s    ON s.index_id::text    = e.src_index_id::text
LEFT JOIN file_node_table    fsrc ON fsrc.index_id::text = e.src_index_id::text
LEFT JOIN netflow_node_table nsrc ON nsrc.index_id::text = e.src_index_id::text
LEFT JOIN subject_node_table s2   ON s2.index_id::text   = e.dst_index_id::text
LEFT JOIN file_node_table    f2   ON f2.index_id::text   = e.dst_index_id::text
LEFT JOIN netflow_node_table n2   ON n2.index_id::text   = e.dst_index_id::text
WHERE e.event_uuid = %s
"""

# Process destination
# check_artifacts_in_postgres
EDGE_INFO_BY_DST_PROCESS = """
SELECT DISTINCT ON (source_id, source_type, event_type, dest_id, dest_type)
       edge_id, source_id, source_type, source_label, event_type, dest_id, dest_type, dest_label, dup_count
FROM (
  SELECT
    e.event_uuid AS edge_id,
    e.src_index_id::text AS source_id,
    CASE
      WHEN s.index_id    IS NOT NULL THEN 'process'
      WHEN fsrc.index_id IS NOT NULL THEN 'file'
      WHEN nsrc.index_id IS NOT NULL THEN 'ip'
      ELSE 'unknown'
    END AS source_type,
    COALESCE(
      NULLIF(s.cmd, ''), NULLIF(s.path, ''), fsrc.path,
      (nsrc.src_addr || COALESCE(':'||NULLIF(nsrc.src_port, ''), '') || '->' ||
       nsrc.dst_addr || COALESCE(':'||NULLIF(nsrc.dst_port, ''), ''))
    ) AS source_label,
    e.operation   AS event_type,
    e.dst_index_id::text AS dest_id,
    'process' AS dest_type,
    COALESCE(NULLIF(s2.cmd,''), NULLIF(s2.path,'')) AS dest_label,
    COUNT(*) OVER (
      PARTITION BY e.src_index_id, 
                   CASE WHEN s.index_id IS NOT NULL THEN 'process'
                        WHEN fsrc.index_id IS NOT NULL THEN 'file'
                        WHEN nsrc.index_id IS NOT NULL THEN 'ip'
                        ELSE 'unknown' END,
                   e.dst_index_id, 'process', e.operation
    ) AS dup_count
  FROM event_table e
  LEFT JOIN subject_node_table s    ON s.index_id::text    = e.src_index_id::text
  LEFT JOIN file_node_table    fsrc ON fsrc.index_id::text = e.src_index_id::text
  LEFT JOIN netflow_node_table nsrc ON nsrc.index_id::text = e.src_index_id::text
  JOIN subject_node_table s2        ON s2.index_id::text   = e.dst_index_id::text
  WHERE e.dst_index_id::text = %s
) t
ORDER BY source_id, source_type, dest_id, dest_type, event_type, edge_id
"""

# File destination
# check_artifacts_in_postgres
EDGE_INFO_BY_DST_FILE = """
SELECT DISTINCT ON (source_id, source_type, event_type, dest_id, dest_type)
       edge_id, source_id, source_type, source_label, event_type, dest_id, dest_type, dest_label, dup_count
FROM (
  SELECT
    e.event_uuid AS edge_id,
    e.src_index_id::text AS source_id,
    CASE
      WHEN s.index_id    IS NOT NULL THEN 'process'
      WHEN fsrc.index_id IS NOT NULL THEN 'file'
      WHEN nsrc.index_id IS NOT NULL THEN 'ip'
      ELSE 'unknown'
    END AS source_type,
    COALESCE(
      NULLIF(s.cmd, ''), NULLIF(s.path, ''), fsrc.path,
      (nsrc.src_addr || COALESCE(':'||NULLIF(nsrc.src_port, ''), '') || '->' ||
       nsrc.dst_addr || COALESCE(':'||NULLIF(nsrc.dst_port, ''), ''))
    ) AS source_label,
    e.operation   AS event_type,
    e.dst_index_id::text AS dest_id,
    'file' AS dest_type,
    f.path AS dest_label,
    COUNT(*) OVER (
      PARTITION BY e.src_index_id, 
                   CASE WHEN s.index_id IS NOT NULL THEN 'process'
                        WHEN fsrc.index_id IS NOT NULL THEN 'file'
                        WHEN nsrc.index_id IS NOT NULL THEN 'ip'
                        ELSE 'unknown' END,
                   e.dst_index_id, 'file', e.operation
    ) AS dup_count
  FROM event_table e
  LEFT JOIN subject_node_table s    ON s.index_id::text    = e.src_index_id::text
  LEFT JOIN file_node_table    fsrc ON fsrc.index_id::text = e.src_index_id::text
  LEFT JOIN netflow_node_table nsrc ON nsrc.index_id::text = e.src_index_id::text
  JOIN file_node_table f            ON f.index_id::text    = e.dst_index_id::text
  WHERE e.dst_index_id::text = %s
    AND replace(coalesce(f.path, ''), '\\', '/') !~ '^/proc(/|$)'  -- exclude /proc and /proc/*
) t
ORDER BY source_id, source_type, event_type, dest_id, dest_type, edge_id
"""

# IP destination (netflow)
# check_artifacts_in_postgres
EDGE_INFO_BY_DST_IP = """
SELECT DISTINCT ON (source_id, source_type, event_type, dest_id, dest_type)
       edge_id, source_id, source_type, source_label, event_type, dest_id, dest_type, dest_label, dup_count
FROM (
  SELECT
    e.event_uuid AS edge_id,
    e.src_index_id::text AS source_id,
    CASE
      WHEN s.index_id    IS NOT NULL THEN 'process'
      WHEN fsrc.index_id IS NOT NULL THEN 'file'
      WHEN nsrc.index_id IS NOT NULL THEN 'ip'
      ELSE 'unknown'
    END AS source_type,
    COALESCE(
      NULLIF(s.cmd, ''), NULLIF(s.path, ''), fsrc.path,
      (nsrc.src_addr || COALESCE(':'||NULLIF(nsrc.src_port, ''), '') || '->' ||
       nsrc.dst_addr || COALESCE(':'||NULLIF(nsrc.dst_port, ''), ''))
    ) AS source_label,
    e.operation   AS event_type,
    e.dst_index_id::text AS dest_id,
    'ip' AS dest_type,
    (n.dst_addr || COALESCE(':'||NULLIF(n.dst_port, ''), '')) AS dest_label,
    COUNT(*) OVER (
      PARTITION BY e.src_index_id, 
                   CASE WHEN s.index_id IS NOT NULL THEN 'process'
                        WHEN fsrc.index_id IS NOT NULL THEN 'file'
                        WHEN nsrc.index_id IS NOT NULL THEN 'ip'
                        ELSE 'unknown' END,
                   e.dst_index_id, 'ip', e.operation
    ) AS dup_count
  FROM event_table e
  LEFT JOIN subject_node_table s    ON s.index_id::text    = e.src_index_id::text
  LEFT JOIN file_node_table    fsrc ON fsrc.index_id::text = e.src_index_id::text
  LEFT JOIN netflow_node_table nsrc ON nsrc.index_id::text = e.src_index_id::text
  JOIN netflow_node_table n         ON n.index_id::text    = e.dst_index_id::text
  WHERE e.dst_index_id::text = %s
) t
ORDER BY source_id, source_type, dest_id, dest_type, event_type, edge_id
"""

# -------------------------------------------------------------------
# Queries
# -------------------------------------------------------------------
NODE_QUERY_PROCESS_STRICT = """
SELECT DISTINCT s.index_id::text
FROM subject_node_table s
WHERE
  lower(
    regexp_replace(
      replace(split_part(coalesce(s.cmd, ''), ' ', 1), '\\', '/'),
      '.*/', ''
    )
  ) = lower(%s)
  OR
  lower(
    regexp_replace(
      replace(coalesce(s.path, ''), '\\', '/'),
      '.*/', ''
    )
  ) = lower(%s)
"""

# file: match by file path
# check_artifacts_in_postgres
NODE_QUERY_FILE_STRICT = """
SELECT DISTINCT f.index_id::text
FROM file_node_table f
WHERE
  lower(
    regexp_replace(
      replace(coalesce(f.path, ''), '\\', '/'),
      '.*/', ''
    )
  ) = lower(%s)
  AND replace(coalesce(f.path, ''), '\\', '/') !~ '^/proc(/|$)'
"""


# ip: exact match by address only (either direction)
# check_artifacts_in_postgres
NODE_QUERY_IP_ADDR_ONLY = """
SELECT DISTINCT n.index_id::text
FROM netflow_node_table n
WHERE n.src_addr = %s OR n.dst_addr = %s
"""

# ip: exact match by address + port (either direction)
# check_artifacts_in_postgres
NODE_QUERY_IP_WITH_PORT = """
SELECT DISTINCT n.index_id::text
FROM netflow_node_table n
WHERE (n.src_addr = %s AND n.src_port = %s)
   OR (n.dst_addr = %s AND n.dst_port = %s)
"""

# ip: loose/label fallback
# # check_artifacts_in_postgres 
NODE_QUERY_IP_LABEL_FALLBACK = f"""
SELECT DISTINCT n.index_id::text
FROM netflow_node_table n
WHERE (n.src_addr || COALESCE(':'||NULLIF(n.src_port, ''), '') || '->' ||
       n.dst_addr || COALESCE(':'||NULLIF(n.dst_port, ''), '')) ILIKE %s
"""

# ---- EVENTS_FOR_LABELS_SQL: find edges by a *source* label of a given type -> fixed destination type.
# Build SQL map for typed (src_type, dst_type) lookups
EVENTS_FOR_LABELS_SQL = {
    # process -> file
    ("process","file"): """
        SELECT DISTINCT e.event_uuid, e.src_index_id::text,
               COALESCE(NULLIF(s.cmd,''), NULLIF(s.path,'')) AS src_label,
               e.operation, e.dst_index_id::text, f.path AS dst_label
        FROM event_table e
        JOIN subject_node_table s ON s.index_id::text = e.src_index_id::text
        JOIN file_node_table f    ON f.index_id::text = e.dst_index_id::text
        WHERE (s.cmd ILIKE %s OR s.path ILIKE %s)
          AND f.path ILIKE %s
        
;
    """,

    # process -> ip
    ("process","ip"): """
        SELECT DISTINCT e.event_uuid, e.src_index_id::text,
               COALESCE(NULLIF(s.cmd,''), NULLIF(s.path,'')) AS src_label,
               e.operation, e.dst_index_id::text,
               (n.dst_addr || COALESCE(':'||NULLIF(n.dst_port,''), '')) AS dst_label
        FROM event_table e
        JOIN subject_node_table s ON s.index_id::text = e.src_index_id::text
        JOIN netflow_node_table n ON n.index_id::text = e.dst_index_id::text
        WHERE (s.cmd ILIKE %s OR s.path ILIKE %s)
          AND (n.dst_addr || COALESCE(':'||NULLIF(n.dst_port,''), '')) ILIKE %s
        
;
    """,

    # file -> process
    ("file","process"): """
        SELECT DISTINCT e.event_uuid, e.src_index_id::text, f.path AS src_label,
               e.operation, e.dst_index_id::text,
               COALESCE(NULLIF(s.cmd,''), NULLIF(s.path,'')) AS dst_label
        FROM event_table e
        JOIN file_node_table f    ON f.index_id::text = e.src_index_id::text
        JOIN subject_node_table s ON s.index_id::text = e.dst_index_id::text
        WHERE f.path ILIKE %s
          AND (s.cmd ILIKE %s OR s.path ILIKE %s)
        
;
    """,

    # file -> ip
    ("file","ip"): """
        SELECT DISTINCT e.event_uuid, e.src_index_id::text, f.path AS src_label,
               e.operation, e.dst_index_id::text,
               (n.dst_addr || COALESCE(':'||NULLIF(n.dst_port,''), '')) AS dst_label
        FROM event_table e
        JOIN file_node_table f    ON f.index_id::text = e.src_index_id::text
        JOIN netflow_node_table n ON n.index_id::text = e.dst_index_id::text
        WHERE f.path ILIKE %s
          AND (n.dst_addr || COALESCE(':'||NULLIF(n.dst_port,''), '')) ILIKE %s
        
;
    """,

    # ip -> process
    ("ip","process"): """
        SELECT DISTINCT e.event_uuid, e.src_index_id::text,
               (n.src_addr || COALESCE(':'||NULLIF(n.src_port,''), '') || '->' ||
                n.dst_addr || COALESCE(':'||NULLIF(n.dst_port,''), '')) AS src_label,
               e.operation, e.dst_index_id::text,
               COALESCE(NULLIF(s.cmd,''), NULLIF(s.path,'')) AS dst_label
        FROM event_table e
        JOIN netflow_node_table n ON n.index_id::text = e.src_index_id::text
        JOIN subject_node_table s ON s.index_id::text = e.dst_index_id::text
        WHERE (n.src_addr || COALESCE(':'||NULLIF(n.src_port,''), '') || '->' ||
               n.dst_addr || COALESCE(':'||NULLIF(n.dst_port,''), '')) ILIKE %s
          AND (s.cmd ILIKE %s OR s.path ILIKE %s)
        
;
    """,

    # ip -> file
    ("ip","file"): """
        SELECT DISTINCT e.event_uuid, e.src_index_id::text,
               (n.src_addr || COALESCE(':'||NULLIF(n.src_port,''), '') || '->' ||
                n.dst_addr || COALESCE(':'||NULLIF(n.dst_port,''), '')) AS src_label,
               e.operation, e.dst_index_id::text, f.path AS dst_label
        FROM event_table e
        JOIN netflow_node_table n ON n.index_id::text = e.src_index_id::text
        JOIN file_node_table f    ON f.index_id::text = e.dst_index_id::text
        WHERE (n.src_addr || COALESCE(':'||NULLIF(n.src_port,''), '') || '->' ||
               n.dst_addr || COALESCE(':'||NULLIF(n.dst_port,''), '')) ILIKE %s
          AND f.path ILIKE %s
        
;
    """,

    # NEW: file -> file
    ("file","file"): """
        SELECT DISTINCT e.event_uuid, e.src_index_id::text, f1.path AS src_label,
               e.operation, e.dst_index_id::text, f2.path AS dst_label
        FROM event_table e
        JOIN file_node_table f1 ON f1.index_id::text = e.src_index_id::text
        JOIN file_node_table f2 ON f2.index_id::text = e.dst_index_id::text
        WHERE f1.path ILIKE %s
          AND f2.path ILIKE %s
        
;
    """,

    # NEW: process -> process
    ("process","process"): """
        SELECT DISTINCT e.event_uuid, e.src_index_id::text,
               COALESCE(NULLIF(s1.cmd,''), NULLIF(s1.path,'')) AS src_label,
               e.operation, e.dst_index_id::text,
               COALESCE(NULLIF(s2.cmd,''), NULLIF(s2.path,'')) AS dst_label
        FROM event_table e
        JOIN subject_node_table s1 ON s1.index_id::text = e.src_index_id::text
        JOIN subject_node_table s2 ON s2.index_id::text = e.dst_index_id::text
        WHERE (s1.cmd ILIKE %s OR s1.path ILIKE %s)
          AND (s2.cmd ILIKE %s OR s2.path ILIKE %s)
        
;
    """,

    # NEW: ip -> ip
    ("ip","ip"): """
        SELECT DISTINCT e.event_uuid, e.src_index_id::text,
               (n1.src_addr || COALESCE(':'||NULLIF(n1.src_port,''), '') || '->' ||
                n1.dst_addr || COALESCE(':'||NULLIF(n1.dst_port,''), '')) AS src_label,
               e.operation, e.dst_index_id::text,
               (n2.dst_addr || COALESCE(':'||NULLIF(n2.dst_port,''), '')) AS dst_label
        FROM event_table e
        JOIN netflow_node_table n1 ON n1.index_id::text = e.src_index_id::text
        JOIN netflow_node_table n2 ON n2.index_id::text = e.dst_index_id::text
        WHERE (n1.src_addr || COALESCE(':'||NULLIF(n1.src_port,''), '') || '->' ||
               n1.dst_addr || COALESCE(':'||NULLIF(n1.dst_port,''), '')) ILIKE %s
          AND (n2.dst_addr || COALESCE(':'||NULLIF(n2.dst_port,''), '')) ILIKE %s
        
;
    """,
}



