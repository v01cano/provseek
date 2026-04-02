import os, json
from pathlib import Path

from dotenv import load_dotenv
load_dotenv()

from deepeval import evaluate
from deepeval.test_case import LLMTestCase
from deepeval.metrics import (
    FaithfulnessMetric,
    ContextualRecallMetric,
    ContextualPrecisionMetric,
    ContextualRelevancyMetric,
)

from agent import rag_with_reasoner
from evaluation.utils import extract_answer, retrieve_context


def build_test_cases(qa_json: Path) -> list[LLMTestCase]:
    cases = []
    with qa_json.open("r", encoding="utf-8") as f:
        for idx, pair in enumerate(json.load(f)["qa_pairs"]):
            q, gold = pair["question"], pair["answer"]
            
            answer = rag_with_reasoner(q)
            context = retrieve_context(q)
            
            llm_output = LLMTestCase(
                    input=q,
                    actual_output=extract_answer(answer),
                    expected_output=gold,
                    retrieval_context=context,
                )

            cases.append(
                llm_output
            )
            
    return cases

def main():
    os.environ["DEEPEVAL_OPENAI_API_KEY"] = os.getenv("OPENAI_API_KEY", "")
    
    metrics = [
        FaithfulnessMetric(threshold=0.5),
        ContextualRecallMetric(threshold=0.5),
        ContextualPrecisionMetric(threshold=0.2),
        ContextualRelevancyMetric(threshold=0.2),
    ]

    test_cases = build_test_cases(Path("evaluation")/"qa-data"/"intelligence-extraction"/"THEIA-E3_qa_pairs.json")
    
    evaluate(test_cases=test_cases, metrics=metrics)

if __name__ == "__main__":
    main()
