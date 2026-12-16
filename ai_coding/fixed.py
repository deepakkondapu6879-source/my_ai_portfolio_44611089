"""Fixed version: safe division and empty-input handling."""

def safe_divide(numerator, denominator):
    """Return numerator / denominator, or 0.0 when the denominator is zero."""
    return numerator / denominator if denominator else 0.0


def compute_metrics(y_true, y_pred):
    if len(y_true) != len(y_pred):
        raise ValueError("y_true and y_pred must have the same length.")
    if not y_true:
        raise ValueError("Cannot compute metrics on an empty list.")

    pairs = list(zip(y_true, y_pred))
    tp = sum(1 for t, p in pairs if t == "Phishing" and p == "Phishing")
    fp = sum(1 for t, p in pairs if t == "Legitimate" and p == "Phishing")
    fn = sum(1 for t, p in pairs if t == "Phishing" and p == "Legitimate")
    tn = sum(1 for t, p in pairs if t == "Legitimate" and p == "Legitimate")

    accuracy = safe_divide(tp + tn, len(y_true))
    precision = safe_divide(tp, tp + fp)
    recall = safe_divide(tp, tp + fn)
    f1 = safe_divide(2 * precision * recall, precision + recall)
    return {"accuracy": accuracy, "precision": precision, "recall": recall, "f1": f1,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn}


if __name__ == "__main__":
    print(compute_metrics(["Phishing", "Legitimate"], ["Phishing", "Legitimate"]))
    print(compute_metrics(["Phishing", "Phishing"], ["Legitimate", "Legitimate"]))
    try:
        compute_metrics([], [])
    except ValueError as err:
        print("Handled empty input:", err)
