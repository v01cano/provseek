from threading import RLock
from typing import List, Tuple

class Results:
    """
    Shared, thread-safe store for UI-visible results.
    Always mutate in place via this API—never rebind the lists.
    """
    def __init__(self) -> None:
        self._lock = RLock()
        
        # [DB: <>] artifact_type=<>, artifact_label='<>', edge_id=<>, source_id=<>, source_type=<>, source_label='<>', event_type='<>', dest_id=<>, dest_type=<>, dest_label='<>'
        self.POSTGRES_ARTIFACT_RESULTS: List[str] = []
        # [DB: <>] edge_id=<>, source_id=<>, source_type=<>, source_label='<>', event_type='<>', dest_id=<>, dest_type=<>, dest_label='<>'
        self.EDGE_INFO_RESULTS: List[str] = []
        # [DB: <>] source_id='<>', source_type='<>', event_type='<>'
        self.EVENTTYPE_ID_RESULTS: List[str] = []
        # [DB: <>] node_id='<>', node_type='<>', labels=<>
        self.NODE_INFO_RESULTS: List[str] = []
        
        self.step_num = 0

    def reset_artifacts(self) -> None:
        with self._lock:
            self.POSTGRES_ARTIFACT_RESULTS.clear()

    def reset_edges(self) -> None:
        with self._lock:
            self.EDGE_INFO_RESULTS.clear()

    def reset_events(self) -> None:
        with self._lock:
            self.EVENTTYPE_ID_RESULTS.clear()

    def reset_nodes(self) -> None:
        with self._lock:
            self.NODE_INFO_RESULTS.clear()
    
    def reset_step_num(self) -> None:
        with self._lock:
            self.step_num = 0

    # ---- appends
    def append_artifact(self, line: str) -> None:
        with self._lock:
            self.POSTGRES_ARTIFACT_RESULTS.append(line)

    def append_edge(self, line: str) -> None:
        with self._lock:
            self.EDGE_INFO_RESULTS.append(line)

    def append_event(self, line: str) -> None:
        with self._lock:
            self.EVENTTYPE_ID_RESULTS.append(line)

    def append_node(self, line: str) -> None:
        with self._lock:
            self.NODE_INFO_RESULTS.append(line)
            
    def incr_step_num(self) -> None:
        with self._lock:
            self.step_num += 1

    def snapshot(self) -> Tuple[List[str], List[str], List[str], List[str]]:
        with self._lock:
            return (
                list(self.POSTGRES_ARTIFACT_RESULTS),
                list(self.EDGE_INFO_RESULTS),
                list(self.EVENTTYPE_ID_RESULTS),
                list(self.NODE_INFO_RESULTS),
            )

results = Results()
