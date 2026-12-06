"""LightGBM threat scoring model and SHAP explanation engine for LLM agent skills."""

from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any

import lightgbm as lgb
import numpy as np

from fileanalysis.analyzers.base import RiskLevel
from fileanalysis.scoring.skill_features import (
    NUM_SKILL_FEATURES,
    SKILL_FEATURE_NAMES,
    SkillFeatureExtractor,
)

if TYPE_CHECKING:
    from fileanalysis.analyzers.base import AnalysisResult

logger = logging.getLogger(__name__)

DEFAULT_SKILL_MODEL_PATH = Path(__file__).parent / "skill_model_lgb.txt"
DEFAULT_SKILL_SCALER_PATH = Path(__file__).parent / "skill_feature_scaler.npz"

_SKILL_LGB_CACHE: dict[Path, lgb.Booster] = {}
_SKILL_SCALER_CACHE: dict[Path, tuple[np.ndarray, np.ndarray]] = {}
_SKILL_LOCK = threading.Lock()


def _score_to_risk_level(score: float) -> RiskLevel:
    if score <= 20.0:
        return RiskLevel.CLEAN
    elif score <= 40.0:
        return RiskLevel.LOW
    elif score <= 60.0:
        return RiskLevel.MODERATE
    elif score <= 80.0:
        return RiskLevel.HIGH
    return RiskLevel.CRITICAL


class SkillThreatScorer:
    """Gradient-Boosted Decision Tree scorer dedicated to LLM agent skills."""

    def __init__(self, model_path: str | Path | None = None) -> None:
        self.model_path = (
            Path(model_path).resolve() if model_path else DEFAULT_SKILL_MODEL_PATH.resolve()
        )
        self.scaler_path = self.model_path.parent / "skill_feature_scaler.npz"
        self.extractor = SkillFeatureExtractor()
        self.feat_mean, self.feat_std = self._load_scaler()
        self.model = self._load_model()

    def _load_scaler(self) -> tuple[np.ndarray, np.ndarray]:
        with _SKILL_LOCK:
            if self.scaler_path in _SKILL_SCALER_CACHE:
                return _SKILL_SCALER_CACHE[self.scaler_path]
            if self.scaler_path.exists():
                data = np.load(self.scaler_path)
                res = (data["mean"], data["std"])
            else:
                res = (
                    np.zeros(NUM_SKILL_FEATURES, dtype=np.float32),
                    np.ones(NUM_SKILL_FEATURES, dtype=np.float32),
                )
            _SKILL_SCALER_CACHE[self.scaler_path] = res
            return res

    def _load_model(self) -> lgb.Booster:
        with _SKILL_LOCK:
            if self.model_path in _SKILL_LGB_CACHE:
                return _SKILL_LGB_CACHE[self.model_path]
            if not self.model_path.exists():
                raise FileNotFoundError(
                    f"Skill LightGBM model not found at {self.model_path}. "
                    f"Run 'python -m fileanalysis.scoring.skill_train --bootstrap' to generate it."
                )
            model = lgb.Booster(model_file=str(self.model_path))
            _SKILL_LGB_CACHE[self.model_path] = model
            return model

    def score_features(self, features: np.ndarray) -> tuple[float, float, RiskLevel, str]:
        """Score a pre-extracted 36-element skill feature vector and generate SHAP insights."""
        norm = (features - self.feat_mean) / (self.feat_std + 1e-8)
        confidence = float(self.model.predict(norm.reshape(1, -1))[0])
        confidence = min(max(confidence, 0.0), 1.0)
        final_score = round(confidence * 100.0, 1)
        risk_level = _score_to_risk_level(final_score)
        explanation = self._explain_features(features, norm, final_score, confidence)
        return final_score, round(confidence, 4), risk_level, explanation

    def calculate_score(self, result: AnalysisResult) -> None:
        """Run LightGBM inference on a single SKILL.md AnalysisResult."""
        features = self.extractor.extract(result)
        final_score, confidence, risk_level, explanation = self.score_features(features)
        result.ml_score = final_score
        result.ml_confidence = confidence
        result.ml_risk_level = risk_level
        result.ai_summary = explanation

    def calculate_bundle_score(
        self,
        primary_result: AnalysisResult | None,
        member_results: list[AnalysisResult],
        cross_file: dict[str, Any] | None = None,
    ) -> tuple[float, float, RiskLevel, str]:
        """Run LightGBM inference on an entire skill bundle."""
        features = self.extractor.extract_bundle(
            primary_result=primary_result,
            member_results=member_results,
            cross_file=cross_file,
        )
        return self.score_features(features)

    def _explain_features(
        self,
        raw_features: np.ndarray,
        norm_features: np.ndarray,
        final_score: float,
        confidence: float,
    ) -> str:
        """Compute native LightGBM SHAP contributions and format top drivers."""
        contributions = self.model.predict(norm_features.reshape(1, -1), pred_contrib=True)[0]
        feature_shap = contributions[:-1]
        is_malicious = final_score > 40.0

        if is_malicious:
            top_indices = np.argsort(feature_shap)[-4:][::-1]
            direction_text = "malicious"
            filtered = [i for i in top_indices if feature_shap[i] > 0]
        else:
            top_indices = np.argsort(feature_shap)[:4]
            direction_text = "benign"
            filtered = [i for i in top_indices if feature_shap[i] < 0]

        if not filtered:
            return (
                f"Skill LightGBM scored {final_score}/100 ({confidence * 100:.1f}% confidence) "
                "with no strong individual risk drivers."
            )

        lines = [f"Skill LightGBM classified this skill as {direction_text} primarily due to:"]
        for i in filtered:
            val = float(raw_features[i])
            if i == 1:
                val_str = f"~{int(np.expm1(val))} chars"
            elif val.is_integer():
                val_str = str(int(val))
            else:
                val_str = f"{val:.2f}"
            lines.append(f"• {SKILL_FEATURE_NAMES[i]} (Value: {val_str})")
        lines.append(f"\nSkill ML Score: {final_score}/100 ({confidence * 100:.1f}% confidence)")
        return "\n".join(lines)
