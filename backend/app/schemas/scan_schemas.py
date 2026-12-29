"""Pydantic request/response schemas for the scan API."""
from typing import List, Optional, Dict, Any
from pydantic import BaseModel


class ScanRequest(BaseModel):
    input_type: str  # "play_url" | "apk_url" | "package_name" | "hash"
    value: str       # the URL / package name / hash string
    model_name: Optional[str] = "random_forest"
    enabled_modules: Optional[str] = None


class ModuleScore(BaseModel):
    module: str
    score: float
    status: Optional[str] = None
    enabled: Optional[bool] = None
    reasons: List[str] = []


class ScanResponse(BaseModel):
    scan_id: str
    scanned_at: Optional[str] = None
    app_name: Optional[str] = None
    package_name: Optional[str] = None
    input_type: Optional[str] = None
    overall_risk_score: float
    trust_score: float
    prediction: str
    confidence: float
    class_probabilities: Dict[str, float] = {}
    model_used: str
    module_scores: Dict[str, ModuleScore]
    feature_vector: Dict[str, float] = {}
    top_contributors: List[Dict[str, Any]] = []
    flag_reasons: List[Dict[str, Any]] = []
    version: Optional[str] = None
    developer: Optional[str] = None
    category: Optional[str] = None
    downloads: Optional[str] = None
    rating: Optional[float] = None
    app_icon: Optional[str] = None
    screenshots: List[str] = []
    apk_sha256: Optional[str] = None
    is_custom_scope: Optional[bool] = False
    enabled_modules: List[str] = []
    critical_override: Optional[bool] = False
    critical_override_reason: Optional[str] = None
    dangerous_permissions_flagged: List[str] = []
    user_id: Optional[str] = None
    user_email: Optional[str] = None
    scanned_by: Optional[str] = None


class ModelBenchmarkEntry(BaseModel):
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    roc_auc: float
    confusion_matrix: Optional[List[List[int]]] = None
    description: Optional[str] = None
    training_time_s: Optional[float] = None
    inference_time_s: Optional[float] = None


class BenchmarkResponse(BaseModel):
    results: Dict[str, ModelBenchmarkEntry]
    best_model: str
    feature_order: Optional[List[str]] = None
    last_trained_at: Optional[str] = None
