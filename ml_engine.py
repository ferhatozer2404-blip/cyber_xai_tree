"""Small CART training and inference engine for the existing traffic classes."""

import csv
import math
import random
import threading
import unicodedata
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import joblib
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier


ROOT = Path(__file__).resolve().parent
FEATURES = ["paket_boyutu", "sure", "istek_hizi", "hatali_giris", "port_turu"]
MODEL_PATHS = {
    4: ROOT / "cart_model_d4.pkl",
    6: ROOT / "cart_model_d6.pkl",
}
_MODEL_LOCK = threading.Lock()
STANDARD_PORTS = {
    20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995,
    3306, 3389, 5432, 8080, 8443,
}

CLASS_NAMES = {
    "normal": "Normal Trafik",
    "ddos": "DDoS / Flood Saldırısı",
    "high_rate": "Şüpheli Yüksek Hızlı Paket Akışı",
    "exfiltration": "Veri Sızdırma / Şüpheli Transfer",
    "backup": "Büyük Veri Transferi (Yedekleme vb.)",
    "brute_force": "Kaba Kuvvet (Brute-Force) Saldırısı",
    "port_scan": "Port Taraması ve Keşif Aktivitesi",
    "auth_anomaly": "Kimlik Doğrulama Anomalisi",
}

CSV_ALIASES = {
    "paket_boyutu": {
        "paketboyutu", "packetsize", "packetsizebytes", "packetlength",
        "packetlengthmean", "averagepacketsize", "length", "bytes",
    },
    "sure": {"sure", "duration", "flowduration", "connectionduration", "connduration"},
    "istek_hizi": {
        "istekhizi", "requestrate", "flowpackets", "flowpacketss",
        "packetspersecond", "rate", "fwdpacketspers", "flowpacketss",
    },
    "hatali_giris": {
        "hataligiris", "failedlogins", "failedattempts", "numfailedlogins",
        "failedlogin", "errorcount",
    },
    "port_turu": {
        "portturu", "isknownport", "knownport", "porttype", "service",
        "destinationport", "destport", "dstport", "dport",
    },
    "label": {
        "actuallabel", "gerceketiket", "label", "attackcat", "attack",
        "type", "class", "classification", "etiket",
    },
}


def _normalise_text(value: str) -> str:
    decomposed = unicodedata.normalize("NFKD", str(value))
    return "".join(char for char in decomposed if not unicodedata.combining(char)).lower()


def _normalise_header(value: str) -> str:
    return "".join(char for char in _normalise_text(value) if char.isalnum())


def _port_value(value) -> int:
    text = _normalise_text(value).strip()
    if text in {"true", "yes", "evet", "known", "standard", "standart", "standartport"}:
        return 1
    if text in {"false", "no", "hayir", "unknown", "bilinmeyen", "bilinmeyenport"}:
        return 0
    try:
        port = int(float(text))
    except (TypeError, ValueError):
        return 0
    return int(port in STANDARD_PORTS) if port not in (0, 1) else port


def _canonical_label(value: str) -> Optional[str]:
    label = _normalise_text(value)
    if any(token in label for token in ("benign", "normal", "normal trafik", "safe")):
        return CLASS_NAMES["normal"]
    if any(token in label for token in ("ddos", "flood", "dos")):
        return CLASS_NAMES["ddos"]
    if any(token in label for token in ("brute", "kaba kuvvet")):
        return CLASS_NAMES["brute_force"]
    if any(token in label for token in ("portscan", "port scan", "port tarama", "kesif", "scan")):
        return CLASS_NAMES["port_scan"]
    if any(token in label for token in ("exfil", "sizdir", "infiltration")):
        return CLASS_NAMES["exfiltration"]
    if any(token in label for token in ("backup", "yedekleme")):
        return CLASS_NAMES["backup"]
    if any(token in label for token in ("auth", "kimlik", "login anomaly")):
        return CLASS_NAMES["auth_anomaly"]
    if any(token in label for token in ("high rate", "hizli", "high flow")):
        return CLASS_NAMES["high_rate"]
    return None


def _read_labeled_csvs() -> List[Tuple[List[float], str]]:
    csv_paths = list(ROOT.glob("*.csv"))
    for folder_name in ("data", "datasets"):
        folder = ROOT / folder_name
        if folder.is_dir():
            csv_paths.extend(folder.rglob("*.csv"))

    samples = []
    for csv_path in sorted(set(csv_paths)):
        with csv_path.open("r", encoding="utf-8-sig", newline="") as csv_file:
            reader = csv.DictReader(csv_file)
            if not reader.fieldnames:
                continue
            normalised_headers = {
                _normalise_header(header): header for header in reader.fieldnames if header
            }
            columns = {}
            for name, aliases in CSV_ALIASES.items():
                for alias in aliases | {_normalise_header(name)}:
                    if alias in normalised_headers:
                        columns[name] = normalised_headers[alias]
                        break
            if not all(feature in columns for feature in FEATURES) or "label" not in columns:
                continue

            for row in reader:
                try:
                    label = _canonical_label(row[columns["label"]])
                    if not label:
                        continue
                    packet_size = float(row[columns["paket_boyutu"]])
                    duration = float(row[columns["sure"]])
                    request_rate = float(row[columns["istek_hizi"]])
                    failed_logins = float(row[columns["hatali_giris"]])
                    port_type = _port_value(row[columns["port_turu"]])
                    values = [packet_size, duration, request_rate, failed_logins, port_type]
                    if not all(math.isfinite(value) and value >= 0 for value in values):
                        continue
                except (TypeError, ValueError, KeyError):
                    continue
                samples.append((values, label))
    return samples


def _classify(values: List[float]) -> str:
    packet_size, duration, request_rate, failed_logins, port_type = values
    known_port = port_type >= 0.5

    if packet_size > 1500:
        if duration < 0.5:
            return CLASS_NAMES["ddos"] if request_rate >= 80 else CLASS_NAMES["high_rate"]
        return CLASS_NAMES["backup"] if known_port else CLASS_NAMES["exfiltration"]
    if not known_port and failed_logins > 3:
        return CLASS_NAMES["brute_force"]
    if not known_port and duration < 0.2 and packet_size < 200:
        return CLASS_NAMES["port_scan"]
    if failed_logins > 3:
        return CLASS_NAMES["auth_anomaly"]
    return CLASS_NAMES["normal"]


def _noisy_samples() -> List[Tuple[List[float], str]]:
    rng = random.Random(42)
    scenarios = [
        (480, 1.8, 18, 0, 1, 180, 0.9),
        (2350, 0.28, 125, 0, 1, 260, 0.10),
        (2250, 0.30, 42, 0, 0, 300, 0.12),
        (3200, 5.2, 24, 0, 0, 650, 1.8),
        (2850, 4.5, 35, 0, 1, 550, 1.5),
        (570, 1.2, 28, 8, 0, 190, 0.65),
        (105, 0.11, 34, 1, 0, 45, 0.035),
        (620, 1.5, 20, 8, 1, 210, 0.7),
    ]
    samples = []
    for center_packet, center_duration, center_rate, center_failed, center_port, packet_noise, duration_noise in scenarios:
        for _ in range(400):
            packet_size = max(40, rng.gauss(center_packet, packet_noise))
            duration = max(0.01, rng.gauss(center_duration, duration_noise))
            request_rate = max(0, rng.gauss(center_rate, max(4, center_rate * 0.18)))
            failed_logins = max(0, round(rng.gauss(center_failed, 1.2 if center_failed else 0.7)))
            known_port = center_port if rng.random() >= 0.04 else 1 - center_port
            values = [packet_size, duration, request_rate, failed_logins, known_port]
            samples.append((values, _classify(values)))
    return samples


def _dataset() -> Tuple[List[List[float]], List[str], str]:
    csv_samples = _read_labeled_csvs()
    if csv_samples:
        return [row for row, _ in csv_samples], [label for _, label in csv_samples], "CSV"
    samples = _noisy_samples()
    return [row for row, _ in samples], [label for _, label in samples], "sentetik"


def _metric_summary(model: DecisionTreeClassifier) -> Dict[str, object]:
    return dict(model.ml_metrics_)


def train_models() -> Dict[int, Dict[str, object]]:
    features, labels, source = _dataset()
    if len(features) < 2:
        raise ValueError("Eğitim için en az iki geçerli etiketli örnek gerekir.")

    label_counts = {label: labels.count(label) for label in set(labels)}
    test_count = math.ceil(len(labels) * 0.2)
    stratify = labels if min(label_counts.values()) >= 2 and test_count >= len(label_counts) else None
    x_train, x_test, y_train, y_test = train_test_split(
        features, labels, test_size=0.2, random_state=42, stratify=stratify
    )

    reports = {}
    for depth, model_path in MODEL_PATHS.items():
        model = DecisionTreeClassifier(
            criterion="gini", max_depth=depth, random_state=42
        )
        model.fit(x_train, y_train)
        predictions = model.predict(x_test)
        metrics = {
            "accuracy": round(float(accuracy_score(y_test, predictions)), 4),
            "weighted_f1": round(float(f1_score(y_test, predictions, average="weighted", zero_division=0)), 4),
            "node_count": int(model.tree_.node_count),
            "depth": int(model.tree_.max_depth),
            "max_depth": depth,
            "dataset": source,
            "train_samples": len(x_train),
            "test_samples": len(x_test),
        }
        model.ml_metrics_ = metrics
        joblib.dump(model, model_path)
        reports[depth] = metrics
        print(f"CART max_depth={depth}: {metrics}")
    return reports


def ensure_models() -> Dict[int, DecisionTreeClassifier]:
    with _MODEL_LOCK:
        if not all(path.is_file() for path in MODEL_PATHS.values()):
            train_models()
        return {depth: joblib.load(path) for depth, path in MODEL_PATHS.items()}


def get_model_metrics(models: Dict[int, DecisionTreeClassifier]) -> List[Dict[str, object]]:
    return [_metric_summary(models[depth]) for depth in sorted(models)]


def predict(models: Dict[int, DecisionTreeClassifier], values: Dict[str, object]) -> Dict[str, dict]:
    try:
        row = [
            float(values["paket_boyutu"]),
            float(values["sure"]),
            float(values["istek_hizi"]),
            float(values["hatali_giris"]),
            float(_port_value(values["port_turu"])),
        ]
    except (TypeError, ValueError, KeyError) as exc:
        raise ValueError("Beş öznitelik geçerli sayısal/port değerleri içermelidir.") from exc
    if not all(math.isfinite(value) and value >= 0 for value in row):
        raise ValueError("Öznitelik değerleri sonlu ve sıfır veya daha büyük olmalıdır.")

    result = {}
    for depth, model in models.items():
        probabilities = model.predict_proba([row])[0]
        best_index = int(probabilities.argmax())
        result[f"cart_model_d{depth}"] = {
            "class": str(model.classes_[best_index]),
            "confidence": round(float(probabilities[best_index]) * 100, 1),
        }
    return result


if __name__ == "__main__":
    train_models()
