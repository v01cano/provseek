from typing import List
from collections.abc import Mapping

from agent import vectordb


def retrieve_context(query: str, k: int = 5) -> List[str]:
    return [d.page_content for d in vectordb.similarity_search(query, k=k)]


def extract_answer(llm_answer: Mapping[str, str] | str) -> str:
    """
    Extracts the answer string from an LLM output, which can be either
    a raw string or a dictionary of key-value pairs.
    """
    if isinstance(llm_answer, str):
        return llm_answer.strip()
    
    if not isinstance(llm_answer, Mapping):
        raise TypeError(f"Unsupported type: {type(llm_answer)}")
        exit()

    # Filter out None or empty values and join with spaces
    answers_str = " ".join(
        str(val).strip() for val in llm_answer.values() if val
    ).strip()
    
    return answers_str