"""AI-generated first version: evaluation metrics for the phishing detector."""

def compute_metrics(y_true, y_pred):
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == "Phishing" and p == "Phishing")
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == "Legitimate" and p == "Phishing")
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == "Phishing" and p == "Legitimate")
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == "Legitimate" and p == "Legitimate")

    accuracy = (tp + tn) / len(y_true)
    precision = tp / (tp + fp)          # BUG: crashes when tp + fp == 0
    recall = tp / (tp + fn)             # BUG: crashes when tp + fn == 0
    f1 = 2 * precision * recall / (precision + recall)  # BUG: crashes when both are 0
    return {"accuracy": accuracy, "precision": precision, "recall": recall, "f1": f1}


if __name__ == "__main__":
    # Normal case works
    print(compute_metrics(["Phishing", "Legitimate"], ["Phishing", "Legitimate"]))
    # Edge case: the model predicts "Legitimate" for everything (no positive predictions)
    print(compute_metrics(["Phishing", "Phishing"], ["Legitimate", "Legitimate"]))
