"use client";
import clsx from "clsx";
import { ModelBenchmarkEntry } from "@/lib/types";

const MODEL_LABELS: Record<string, string> = {
  random_forest: "Random Forest",
  xgboost: "XGBoost",
  lightgbm: "LightGBM",
  catboost: "CatBoost",
};

export default function ModelComparisonTable({
  results,
  bestModel,
  highlight,
}: {
  results: Record<string, ModelBenchmarkEntry>;
  bestModel: string;
  highlight?: string;
}) {
  const rows = Object.entries(results);

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-xs">
        <thead>
          <tr className="text-left font-mono text-[10px] uppercase font-semibold text-slate-500 tracking-wider border-b border-slate-200">
            <th className="py-2.5 pr-4">Model</th>
            <th className="py-2.5 pr-4">Accuracy</th>
            <th className="py-2.5 pr-4">Precision</th>
            <th className="py-2.5 pr-4">Recall</th>
            <th className="py-2.5 pr-4">F1-Score</th>
            <th className="py-2.5 pr-4">ROC AUC</th>
            <th className="py-2.5 pr-4">Inference Time</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100 font-mono">
          {rows.map(([key, m]) => {
            const isBest = key === bestModel;
            const isSelected = key === highlight;
            return (
              <tr
                key={key}
                className={clsx(
                  "transition-colors",
                  isSelected ? "bg-blue-50/50" : "hover:bg-slate-50"
                )}
              >
                <td className={clsx("py-2.5 pr-4 font-semibold", isSelected ? "text-blue-700" : "text-slate-900")}>
                  {MODEL_LABELS[key] || key}
                  {isBest && (
                    <span className="ml-2 font-mono text-[9px] font-semibold uppercase tracking-wider bg-blue-50 text-blue-700 border border-blue-200/80 px-1.5 py-0.5 rounded">
                      Production Best
                    </span>
                  )}
                </td>
                <td className="py-2.5 pr-4 font-semibold text-slate-800">{m.accuracy}%</td>
                <td className="py-2.5 pr-4 font-semibold text-slate-800">{m.precision}%</td>
                <td className="py-2.5 pr-4 font-semibold text-slate-800">{m.recall}%</td>
                <td className="py-2.5 pr-4 font-bold text-emerald-600">{m.f1_score}%</td>
                <td className="py-2.5 pr-4 font-semibold text-slate-800">{m.roc_auc}</td>
                <td className="py-2.5 pr-4 text-slate-500">
                  {m.inference_time_s != null ? `${m.inference_time_s}s` : "—"}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
