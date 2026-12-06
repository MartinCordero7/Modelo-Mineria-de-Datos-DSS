import numpy as np
import pandas as pd

from training.train_models import binary_metrics, binary_threshold_for, select_binary


def test_threshold_prefers_discriminating_both_classes():
    truth = [0, 0, 1, 1, 1, 1, 1, 1]
    scores = np.asarray([0.49, 0.51, 0.52, 0.53, 0.54, 0.61, 0.71, 0.81])

    threshold = binary_threshold_for(truth, scores)

    result = binary_metrics(truth, scores >= threshold)
    assert result["specificity"] == 1.0
    assert result["recall"] == 1.0
    assert result["mcc"] == 1.0
    assert result["false_positive_rate"] == 0.0


def test_dummy_is_reported_but_cannot_be_selected():
    frame = pd.DataFrame({
        "code_snippet": ["value = 1", "value = 2", "value = 3", "value = 4"],
        "is_vulnerable": [0, 0, 1, 1],
        "similarity_group": ["a", "b", "c", "d"],
        "id": ["a", "b", "c", "d"],
    })

    _, selection, comparison = select_binary(frame, frame, seed=42)

    assert selection["algorithm"] != "dummy"
    assert len([entry for entry in comparison if entry["algorithm"] == "dummy"]) == 1
