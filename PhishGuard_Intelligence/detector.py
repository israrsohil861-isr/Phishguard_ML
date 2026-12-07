from functools import lru_cache
from pathlib import Path
import pickle
import sys
import warnings
from urllib.parse import urlsplit

import numpy as np
from sklearn.tree import _tree

import featureExtraction

warnings.filterwarnings(
    "ignore",
    message=r"Trying to unpickle estimator .* from version .*",
)

MODEL_PATH = Path(__file__).with_name("RandomForestModel.sav")

# These thresholds preserve the existing UI categories. They are project
# thresholds, not clinically/security-calibrated probabilities.
SAFE_MAX = 39
SUSPICIOUS_MAX = 69


def _load_compatible_model():
    """Load the supplied legacy Random Forest pickle with compatibility shims.

    Only load model files that you trust. Pickle files can execute code while
    being deserialized.
    """
    import sklearn.ensemble._forest as forest
    import sklearn.tree._classes as tree_classes

    sys.modules["sklearn.ensemble.forest"] = forest
    sys.modules["sklearn.tree.tree"] = tree_classes

    class CompatibleTree(_tree.Tree):
        def __setstate__(self, state):
            nodes = state.get("nodes") if isinstance(state, dict) else None
            if nodes is not None and "missing_go_to_left" not in nodes.dtype.names:
                converted = np.zeros(nodes.shape, dtype=_tree.NODE_DTYPE)
                for name in nodes.dtype.names:
                    converted[name] = nodes[name]
                state = dict(state)
                state["nodes"] = converted
            return super().__setstate__(state)

    class CompatibleUnpickler(pickle.Unpickler):
        def find_class(self, module, name):
            if module == "sklearn.tree._tree" and name == "Tree":
                return CompatibleTree
            return super().find_class(module, name)

    if not MODEL_PATH.is_file():
        raise FileNotFoundError("RandomForestModel.sav was not found.")

    with MODEL_PATH.open("rb") as model_file:
        model = CompatibleUnpickler(model_file).load()

    if not hasattr(model, "estimators_") or not model.estimators_:
        raise RuntimeError("The saved model is not a fitted Random Forest.")

    # Compatibility for older scikit-learn RandomForest pickles.
    if not hasattr(model, "estimator") and hasattr(model, "base_estimator"):
        model.estimator = model.base_estimator

    for estimator in model.estimators_:
        if not hasattr(estimator, "monotonic_cst"):
            estimator.monotonic_cst = None

    expected = getattr(model.estimators_[0], "n_features_", None)
    if expected is None:
        expected = getattr(model.estimators_[0].tree_, "n_features", None)
    if expected is not None and expected != 13:
        raise RuntimeError(
            f"Model expects {expected} features, but this project defines 13."
        )

    return model


@lru_cache(maxsize=1)
def get_model():
    return _load_compatible_model()


def _normalize_url(url: str) -> str:
    if not isinstance(url, str):
        raise ValueError("Please enter a valid website URL.")

    url = url.strip()
    if not url:
        raise ValueError("Please enter a URL.")

    if any(ord(char) < 32 or char.isspace() for char in url):
        raise ValueError("URL must not contain spaces or control characters.")

    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlsplit(url)
        # Accessing .port validates malformed/out-of-range port numbers.
        _ = parsed.port
        hostname = parsed.hostname
    except ValueError:
        raise ValueError("Please enter a valid website URL.") from None

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not parsed.netloc or not hostname:
        raise ValueError("Please enter a valid website URL.")

    if hostname.startswith(".") or hostname.endswith(".."):
        raise ValueError("Please enter a valid website hostname.")

    try:
        hostname.encode("idna")
    except UnicodeError:
        raise ValueError("The website hostname is invalid.") from None

    return url


def _model_vote_score(features):
    """Return the percentage of decision trees voting for class 1 (phishing).

    This is a tree-vote percentage, NOT a calibrated probability or guaranteed
    confidence score.
    """
    model = get_model()
    matrix = features.to_numpy(dtype=float)

    expected = getattr(model.estimators_[0], "n_features_", 13)
    if matrix.ndim != 2 or matrix.shape != (1, expected):
        raise ValueError(
            f"Feature extraction returned {matrix.shape}; model expects one "
            f"row with {expected} features."
        )

    votes = [int(tree.predict(matrix)[0]) for tree in model.estimators_]
    if not votes:
        prediction = int(model.predict(matrix)[0])
        return 100 if prediction == 1 else 0, 1, 1

    phishing_votes = sum(vote == 1 for vote in votes)
    return round((phishing_votes / len(votes)) * 100), phishing_votes, len(votes)


def _category(score):
    if score >= 70:
        return "Risky", "The model's decision trees show a high phishing vote share."
    if score >= 40:
        return "Suspicious", "The model's decision trees show a mixed phishing vote share."
    return "Safe", "The model's decision trees show a low phishing vote share. This is not a safety guarantee."


def analyze_url(url):
    normalized = _normalize_url(url)
    features = featureExtraction.getAttributess(normalized)

    # Keep the saved model's original 13-feature order and meanings intact.
    if features.shape != (1, 13):
        raise RuntimeError(
            f"Feature extraction must return 13 features; received {features.shape}."
        )

    score, phishing_votes, tree_count = _model_vote_score(features)
    label, message = _category(score)

    feature_values = {
        name: int(value)
        for name, value in features.iloc[0].to_dict().items()
    }

    return {
        "url": normalized,
        "label": label,
        "score": score,
        "score_type": "phishing_tree_vote_percentage",
        "score_explanation": (
            f"{phishing_votes} of {tree_count} decision trees voted for phishing. "
            "This is not a calibrated probability."
        ),
        "tree_votes": {"phishing": phishing_votes, "total": tree_count},
        "message": message,
        "features": feature_values,
    }
