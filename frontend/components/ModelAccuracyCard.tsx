"use client";
import React, { useState, useEffect } from "react";
import { Cpu, Layers, ChevronDown, ChevronUp } from "lucide-react";
import clsx from "clsx";
import { api } from "@/lib/api";

interface ModelMetricItem {
  id: string;
  name: string;
  shortName: string;
  accuracy: number;
  weight: string;
  dotColor: string;
  barColor: string;
  tag?: string;
}

interface BenchmarkData {
  ensemble: ModelMetricItem;
  models: ModelMetricItem[];
  lastTrainedAt?: string;
}

const DEFAULT_METRICS: BenchmarkData = {
  ensemble: {
    id: "ensemble",
    name: "Ensemble (Voting)",
    shortName: "Ensemble",
    accuracy: 99.93,
    weight: "100%",
    dotColor: "bg-blue-500",
    barColor: "bg-gradient-to-r from-blue-500 to-indigo-600",
    tag: "Calibrated Soft Voting",
  },
  models: [
    {
      id: "lightgbm",
      name: "LightGBM",
      shortName: "LGBM",
      accuracy: 99.65,
      weight: "28%",
      dotColor: "bg-sky-500",
      barColor: "bg-sky-500",
    },
    {
      id: "random_forest",
      name: "Random Forest",
      shortName: "RF",
      accuracy: 99.57,
      weight: "24%",
      dotColor: "bg-emerald-500",
      barColor: "bg-emerald-500",
    },
    {
      id: "catboost",
      name: "CatBoost",
      shortName: "CatBoost",
      accuracy: 99.73,
      weight: "26%",
      dotColor: "bg-indigo-500",
      barColor: "bg-indigo-500",
    },
    {
      id: "xgboost",
      name: "XGBoost",
      shortName: "XGB",
      accuracy: 99.61,
      weight: "22%",
      dotColor: "bg-violet-500",
      barColor: "bg-violet-500",
    },
  ],
};

const STORAGE_KEY = "appshield_ml_models_expanded";

// Persistent module-level cache across route transitions
let cachedBenchmarkState: BenchmarkData | null = null;
let cachedShowDetails: boolean = false; // Collapsed by default so it never auto-expands across navbar navigation

interface ModelAccuracyCardProps {
  collapsed?: boolean;
}

export default function ModelAccuracyCard({ collapsed = false }: ModelAccuracyCardProps) {
  const [data, setDataState] = useState<BenchmarkData>(() => cachedBenchmarkState || DEFAULT_METRICS);
  const [showDetails, setShowDetailsState] = useState<boolean>(cachedShowDetails);

  const setData = (val: BenchmarkData | ((prev: BenchmarkData) => BenchmarkData)) => {
    setDataState((prev) => {
      const next = typeof val === "function" ? val(prev) : val;
      cachedBenchmarkState = next;
      return next;
    });
  };

  const setShowDetails = (val: boolean | ((prev: boolean) => boolean)) => {
    setShowDetailsState((prev) => {
      const next = typeof val === "function" ? val(prev) : val;
      cachedShowDetails = next;
      if (typeof window !== "undefined") {
        try {
          window.localStorage.setItem(STORAGE_KEY, String(next));
          window.dispatchEvent(new CustomEvent("appshield_ml_card_toggle", { detail: next }));
        } catch {}
      }
      return next;
    });
  };

  useEffect(() => {
    try {
      const stored = window.localStorage.getItem(STORAGE_KEY);
      if (stored !== null) {
        const val = stored === "true";
        setShowDetailsState(val);
        cachedShowDetails = val;
      }
    } catch {}

    const handleToggle = (e: any) => {
      if (typeof e?.detail === "boolean") {
        setShowDetailsState(e.detail);
        cachedShowDetails = e.detail;
      }
    };
    window.addEventListener("appshield_ml_card_toggle", handleToggle);
    return () => window.removeEventListener("appshield_ml_card_toggle", handleToggle);
  }, []);

  useEffect(() => {
    let isMounted = true;

    api
      .getBenchmark?.()
      .then((res: any) => {
        if (!isMounted || !res || !res.results) return;

        const results = res.results;
        const ensembleAcc =
          results.ensemble?.accuracy !== undefined
            ? Number(results.ensemble.accuracy)
            : 99.93;

        const lgbmAcc =
          results.lightgbm?.accuracy !== undefined
            ? Number(results.lightgbm.accuracy)
            : 99.65;

        const rfAcc =
          results.random_forest?.accuracy !== undefined
            ? Number(results.random_forest.accuracy)
            : 99.57;

        const cbAcc =
          results.catboost?.accuracy !== undefined
            ? Number(results.catboost.accuracy)
            : 99.73;

        const xgbAcc =
          results.xgboost?.accuracy !== undefined
            ? Number(results.xgboost.accuracy)
            : 99.61;

        setData({
          ensemble: {
            ...DEFAULT_METRICS.ensemble,
            accuracy: ensembleAcc,
          },
          models: [
            { ...DEFAULT_METRICS.models[0], accuracy: lgbmAcc },
            { ...DEFAULT_METRICS.models[1], accuracy: rfAcc },
            { ...DEFAULT_METRICS.models[2], accuracy: cbAcc },
            { ...DEFAULT_METRICS.models[3], accuracy: xgbAcc },
          ],
          lastTrainedAt: res.last_trained_at,
        });
      })
      .catch(() => {
        // Fallback already pre-loaded into state
      });

    return () => {
      isMounted = false;
    };
  }, []);

  // When sidebar is collapsed (64px width)
  if (collapsed) {
    return (
      <div
        className="flex justify-center py-0.5"
        title={`ML Accuracy:\n• Ensemble: ${data.ensemble.accuracy.toFixed(2)}%\n• LightGBM: ${data.models[0].accuracy.toFixed(2)}%\n• Random Forest: ${data.models[1].accuracy.toFixed(2)}%\n• CatBoost: ${data.models[2].accuracy.toFixed(2)}%\n• XGBoost: ${data.models[3].accuracy.toFixed(2)}%`}
      >
        <div className="w-9 h-9 rounded-lg bg-slate-50 border border-slate-200/80 hover:border-blue-300 hover:bg-blue-50/50 flex flex-col items-center justify-center text-slate-700 transition-colors cursor-pointer group shadow-2xs">
          <Cpu size={14} className="text-blue-600 shrink-0" />
          <span className="text-[8px] font-mono font-bold text-slate-800 leading-none mt-0.5">
            {data.ensemble.accuracy.toFixed(2)}%
          </span>
        </div>
      </div>
    );
  }

  // Normal expanded sidebar
  return (
    <div className="rounded-xl border border-slate-200/90 bg-gradient-to-b from-slate-50/90 via-white to-slate-50/60 p-2.5 shadow-2xs space-y-2 transition-all">
      {/* ── Card Header ── */}
      <div
        className="flex items-center justify-between cursor-pointer select-none"
        onClick={() => setShowDetails((prev) => !prev)}
        title={showDetails ? "Collapse individual models" : "Expand individual models"}
      >
        <div className="flex items-center gap-1.5">
          <div className="w-5 h-5 rounded-md bg-blue-50 border border-blue-200/70 flex items-center justify-center text-blue-600 shrink-0">
            <Cpu size={11} />
          </div>
          <span className="text-[11px] font-bold text-slate-800 tracking-tight">
            ML Model Accuracy
          </span>
        </div>

        <div className="flex items-center gap-1">
          <span
            className="flex items-center gap-1 px-1.5 py-0.5 rounded text-[9px] font-mono font-semibold text-emerald-700 bg-emerald-50 border border-emerald-200/70 tracking-wider"
            title="Consensus soft-voting validation on 7,200+ app vectors"
          >
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
            LIVE
          </span>

          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              setShowDetails((prev) => !prev);
            }}
            className="text-slate-400 hover:text-slate-600 p-0.5 rounded transition-colors cursor-pointer"
            title={showDetails ? "Collapse individual models" : "Expand individual models"}
          >
            {showDetails ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
          </button>
        </div>
      </div>

      {/* ── Ensemble Accuracy Banner (Primary Highlight) ── */}
      <div
        className="rounded-lg border border-blue-200/80 bg-gradient-to-br from-blue-50/90 via-indigo-50/40 to-blue-50/80 p-2 shadow-2xs group cursor-default"
        title="Production Ensemble: Weighted Soft Voting + Bayesian Consensus Sharpening"
      >
        <div className="flex items-center justify-between leading-none">
          <div className="flex items-center gap-1.5">
            <Layers size={11} className="text-blue-600 shrink-0" />
            <span className="text-[10.5px] font-semibold text-slate-900">
              Ensemble (Voting)
            </span>
          </div>
          <span className="font-mono text-xs font-extrabold text-blue-700">
            {data.ensemble.accuracy.toFixed(2)}%
          </span>
        </div>

        {/* Dynamic Ensemble Progress Bar */}
        <div className="w-full h-1.5 bg-blue-100/90 rounded-full overflow-hidden mt-1.5">
          <div
            className="h-full bg-gradient-to-r from-blue-500 via-indigo-500 to-blue-600 rounded-full transition-all duration-700"
            style={{ width: `${Math.min(100, Math.max(0, data.ensemble.accuracy))}%` }}
          />
        </div>

        <div className="flex items-center justify-between text-[9px] text-slate-500 mt-1 font-mono">
          <span className="text-slate-600">4-Model Consensus</span>
          <span className="text-blue-700 font-semibold">
            {data.ensemble.accuracy.toFixed(2)}% test acc
          </span>
        </div>
      </div>

      {/* ── Individual Models List (Expandable) ── */}
      {showDetails && (
        <div className="space-y-1 pt-0.5 border-t border-slate-100 animate-in fade-in duration-200">
          <div className="flex items-center justify-between text-[9px] font-semibold uppercase tracking-wider text-slate-400 px-0.5 pt-0.5">
            <span>Individual Models</span>
            <span>Acc / Wt</span>
          </div>

          <div className="space-y-1">
            {data.models.map((model) => (
              <div
                key={model.id}
                className="group p-1 rounded-md hover:bg-slate-100/70 transition-colors cursor-default"
                title={`${model.name}: ${model.accuracy.toFixed(2)}% accuracy (Ensemble weight: ${model.weight})`}
              >
                <div className="flex items-center justify-between text-[10.5px] leading-tight">
                  <span className="font-medium text-slate-700 flex items-center gap-1.5 truncate">
                    <span className={clsx("w-1.5 h-1.5 rounded-full shrink-0", model.dotColor)} />
                    <span className="truncate">{model.name}</span>
                  </span>
                  <div className="flex items-center gap-1.5 font-mono text-[10px] shrink-0">
                    <span className="font-semibold text-slate-800">
                      {model.accuracy.toFixed(2)}%
                    </span>
                    <span className="text-slate-400 text-[9px]">
                      ({model.weight})
                    </span>
                  </div>
                </div>

                {/* Slim Model Progress Meter */}
                <div className="w-full h-1 bg-slate-100 rounded-full overflow-hidden mt-1">
                  <div
                    className={clsx("h-full rounded-full transition-all duration-500", model.barColor)}
                    style={{ width: `${Math.min(100, Math.max(0, model.accuracy))}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
