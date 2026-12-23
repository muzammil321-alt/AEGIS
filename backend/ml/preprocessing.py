"""Feature extraction for security events (pure stdlib)."""
BASELINE = {  # statistics of normal behaviour, used for z-scores
    "failed_logins": (0.5, 0.7),
    "requests_per_min": (35.0, 15.0),
    "bytes_out_mb": (4.0, 2.5),
    "distinct_ports": (2.0, 0.8),
}


def extract_features(event):
    hour = int(event.get("hour", 12))
    hour_deviation = 0.0 if 7 <= hour <= 19 else float(min(abs(hour - 7), abs(hour - 19)) + 3)
    return {
        "failed_logins": float(event.get("failed_logins", 0)),
        "requests_per_min": float(event.get("requests_per_min", 0)),
        "bytes_out_mb": float(event.get("bytes_out_mb", 0.0)),
        "distinct_ports": float(event.get("distinct_ports", 1)),
        "hour_deviation": hour_deviation,
        "new_location": 1.0 if event.get("new_location") else 0.0,
        "sensitive_resource": 1.0 if event.get("sensitive_resource") else 0.0,
    }


def zscore(name, value):
    mean, std = BASELINE[name]
    return (value - mean) / std if std else 0.0
