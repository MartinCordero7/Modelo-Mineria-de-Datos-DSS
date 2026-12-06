from vulnminer.analyzers.js_analyzer import JavaScriptAnalyzer
from vulnminer.ml.inference import InferenceEngine


def test_framework_middleware_supplies_context_without_assigning_api7(tmp_path):
    path = tmp_path / "middleware.ts"
    path.write_text(
        "import { NextResponse } from 'next/server';\n"
        "export function middleware(req: Request) { return NextResponse.next(); }\n"
        "function unrelated() { return NextResponse.next(); }\n",
        encoding="utf-8",
    )
    units = JavaScriptAnalyzer().analyze(path, "test")
    middleware = next(unit for unit in units if unit.line_start == 2)
    unrelated = next(unit for unit in units if unit.line_start == 3)
    engine = InferenceEngine()

    assert engine.has_api_context(middleware, "API7:2023")
    assert not engine.has_api_context(unrelated, "API7:2023")
    assert not engine.has_api_context(middleware, "API2:2023")
    assert not middleware.owasp_api_categories


def test_middleware_name_without_next_import_does_not_supply_context(tmp_path):
    path = tmp_path / "middleware.ts"
    path.write_text("export function middleware() { return true; }\n", encoding="utf-8")
    unit = JavaScriptAnalyzer().analyze(path, "test")[0]
    assert not InferenceEngine().has_api_context(unit, "API7:2023")
