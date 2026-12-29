"use client";
import React, { useEffect } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  ChevronRight,
  X,
} from "lucide-react";
import { ProcessedModule } from "@/lib/dashboardUtils";

interface ModuleInspectorModalProps {
  selectedModule: ProcessedModule | null;
  onClose: () => void;
}

export const ModuleInspectorModal = React.memo(function ModuleInspectorModal({
  selectedModule,
  onClose,
}: ModuleInspectorModalProps) {
  useEffect(() => {
    if (!selectedModule) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedModule, onClose]);

  if (!selectedModule) return null;

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-sm flex items-center justify-center p-4"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="bg-white border border-slate-200 rounded-xl w-full max-w-lg overflow-hidden shadow-dropdown">
        {/* Modal Header */}
        <div className="px-5 py-4 border-b border-slate-100 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="p-1.5 rounded-lg bg-blue-50 text-blue-600">
              {selectedModule.icon}
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h3 className="text-sm font-bold text-slate-900">{selectedModule.name}</h3>
                <span
                  className={`inline-flex items-center justify-center min-w-[24px] h-6 px-1.5 rounded-md border text-xs cursor-help select-none shrink-0 ${
                    selectedModule.statusBadge === "safe"
                      ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                      : selectedModule.statusBadge === "caution"
                      ? "bg-amber-50 text-amber-700 border-amber-200"
                      : "bg-rose-50 text-rose-700 border-rose-200"
                  }`}
                  title={
                    selectedModule.statusBadge === "safe"
                      ? "Safe"
                      : selectedModule.statusBadge === "caution"
                      ? "Caution"
                      : "High Risk"
                  }
                >
                  {selectedModule.statusBadge === "safe" ? (
                    <ShieldCheck size={13} className="text-emerald-600 shrink-0" />
                  ) : selectedModule.statusBadge === "caution" ? (
                    <AlertTriangle size={12} className="text-amber-600 shrink-0" />
                  ) : (
                    <ShieldAlert size={13} className="text-rose-600 shrink-0" />
                  )}
                </span>
              </div>
              <p className="text-[11px] text-slate-500 mt-0.5">{selectedModule.simpleStatus}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-slate-600 p-1.5 rounded-lg hover:bg-slate-100 cursor-pointer transition-colors"
          >
            <X size={16} />
          </button>
        </div>

        <div className="p-5 space-y-4 text-xs max-h-[75vh] overflow-y-auto">
          {/* Section 1: What this check is */}
          <div className="p-3 rounded-lg bg-slate-50 border border-slate-200/80 space-y-1">
            <span className="font-semibold text-slate-900 block text-[11px] uppercase tracking-wider text-slate-500">
              What this check is
            </span>
            <p className="text-slate-700 leading-relaxed text-xs">
              {selectedModule.explanation}
            </p>
          </div>

          {/* Section 2: What our scan found */}
          <div>
            <h4 className="font-semibold text-slate-900 mb-1.5 text-xs">What our scan found:</h4>
            <div className="space-y-1.5">
              {selectedModule.humanizedReasons.map((r, rIdx) => (
                <div key={rIdx} className="flex items-start gap-2 p-2.5 rounded-lg bg-slate-50 border border-slate-200 text-slate-800 text-xs">
                  <ChevronRight size={13} className="text-blue-600 shrink-0 mt-0.5" />
                  <span className="leading-snug">{r}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Section 3: Why it matters */}
          <div className="p-3 rounded-lg bg-amber-50/60 border border-amber-200/60 text-amber-950 space-y-1">
            <span className="font-semibold block text-xs text-amber-900">Why this matters for your device:</span>
            <p className="text-[11px] leading-relaxed text-amber-900/90">
              {selectedModule.whyItMatters}
            </p>
          </div>

          {/* Section 4: Recommended Action */}
          <div className="p-3 rounded-lg bg-blue-50/70 border border-blue-200/60 text-blue-950 space-y-1">
            <span className="font-semibold block text-xs text-blue-900">Recommended Action:</span>
            <p className="text-[11px] leading-relaxed text-blue-900/90">
              {selectedModule.actionAdvice}
            </p>
          </div>

          {/* Collapsible Technical Details for Advanced Users */}
          <details className="text-[11px] text-slate-500 pt-1">
            <summary className="cursor-pointer hover:text-slate-800 font-medium select-none">
              View Technical Telemetry &amp; Scores
            </summary>
            <div className="mt-2 p-2.5 rounded bg-slate-100 font-mono text-[10px] space-y-1 border border-slate-200">
              <div>Technical Engine: {selectedModule.technicalName}</div>
              <div>
                Computed Score:{" "}
                {selectedModule.skipped
                  ? "N/A (Skipped)"
                  : `${selectedModule.score} / 100 (${selectedModule.isSafe ? "Passing" : "Elevated Risk"})`}
              </div>
              <div>Status: {selectedModule.statusText}</div>
            </div>
          </details>

          <div className="pt-2 flex justify-end">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 bg-slate-900 hover:bg-slate-800 text-white rounded-lg font-semibold text-xs transition-colors cursor-pointer"
            >
              Close Explanation
            </button>
          </div>
        </div>
      </div>
    </div>
  );
});

export default ModuleInspectorModal;

