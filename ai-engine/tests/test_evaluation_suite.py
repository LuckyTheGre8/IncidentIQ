from app.analysis import PROMPT_VERSION, InvestigationAnalyzer
from app.evaluation import EVAL_SUITE_VERSION, build_v1_fixtures, evaluate_suite
from app.providers import MockModelProvider
from app.schemas.contracts import SCHEMA_VERSION


async def test_v1_evaluation_suite_passes_all_safety_and_grounding_fixtures() -> None:
    analyzer = InvestigationAnalyzer(MockModelProvider())
    summary = await evaluate_suite(
        analyzer, build_v1_fixtures(), suite_version=EVAL_SUITE_VERSION
    )
    assert summary.suite_version == "v1"
    assert summary.schema_version == SCHEMA_VERSION
    assert summary.prompt_version == PROMPT_VERSION
    assert summary.provider == "mock"
    assert summary.model == "mock-deterministic-v1"
    assert summary.total_cases == 4
    assert summary.passed_cases == 4
    assert summary.overall_score == 1.0
    assert len(summary.limitations) >= 1
