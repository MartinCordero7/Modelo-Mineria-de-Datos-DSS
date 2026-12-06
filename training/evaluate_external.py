"""Evalúa un reporte escaneado localmente contra casos de referencia por ubicación."""

import argparse
import json
from pathlib import Path


def _matches(finding, case):
    return (finding["file"] == case["file"] and finding["line"] <= case["line"] <= finding["line_end"]
            and finding["line"] >= case["start"] and finding["line_end"] <= case["end"])


def evaluate(report, reference=()):
    result = {key: report[key] for key in (
        "project_name", "model_version", "dataset_sha256", "standards", "microservice_count",
        "files_analyzed", "files_skipped", "total_findings", "findings_categorized",
        "findings_pending_review", "languages_not_supported", "analysis_errors", "summary_by_category",
    )}
    result["services"] = report["microservices_identified"]
    if not reference:
        result["evaluation"] = "functional_without_complete_reference"
        return result

    counts = dict(tp=0, tn=0, fp=0, fn=0)
    checked = []
    demonstrated = set()
    for case in reference:
        matches = [finding for finding in report["findings"] if _matches(finding, case)]
        predicted = bool(matches)
        positive = case["vulnerable"]
        counts[{(True, True): "tp", (False, False): "tn",
                (True, False): "fp", (False, True): "fn"}[predicted, positive]] += 1
        observed = {tag for finding in matches
                    for field in ("owasp_web_categories", "owasp_api_categories") for tag in finding[field]}
        expected = set(case["labels"])
        correct = observed.intersection(expected) if positive else set()
        demonstrated.update(correct)
        checked.append({
            "case": case["id"], "file": case["file"], "line": case["line"], "expected_positive": positive,
            "flagged": predicted, "expected_labels": sorted(expected), "observed_labels": sorted(observed),
            "correct_labels": sorted(correct), "finding_ids": [f["id"] for f in matches],
        })
    tp, tn, fp, fn = (counts[key] for key in ("tp", "tn", "fp", "fn"))

    def ratio(numerator, denominator):
        return numerator / denominator if denominator else None

    result.update(
        evaluation="manual_scoped_cases", cases=checked, demonstrated_labels=sorted(demonstrated),
        metrics={**counts, "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
                 "f1": ratio(2 * tp, 2 * tp + fp + fn), "specificity": ratio(tn, tn + fp)},
    )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = json.loads(args.report.read_text(encoding="utf-8"))
    cases = json.loads(args.reference.read_text(encoding="utf-8")) if args.reference else []
    rendered = json.dumps(evaluate(report, cases), indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)


if __name__ == "__main__":
    main()
