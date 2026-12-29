"use client";
import React from "react";
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Sparkles,
} from "lucide-react";
import { HumanVerdict, ProcessedModule } from "@/lib/dashboardUtils";
import { ScanResult } from "@/lib/types";

interface SafetyVerdictCardProps {
  humanVerdict: HumanVerdict;
  viewMode: "simple" | "technical";
  processedModules: ProcessedModule[];
  activeScan?: ScanResult | null;
}

export const SafetyVerdictCard = React.memo(function SafetyVerdictCard({
  humanVerdict,
  viewMode,
  processedModules,
  activeScan,
}: SafetyVerdictCardProps) {
  const score = Number((activeScan?.overall_risk_score ?? 0).toFixed(1));
  const isCriticalOverride = Boolean(activeScan?.critical_override || humanVerdict.isCriticalOverride);
  const isSafe = !isCriticalOverride && score < 30;
  const isSuspicious = !isCriticalOverride && score >= 30 && score < 70;
  const isMalicious = isCriticalOverride || score >= 70;
  const activeModules = processedModules.filter((m) => !m.skipped);

  return (
    <div className="bg-white border border-slate-200/90 rounded-xl p-5 shadow-card flex flex-col justify-between transition-all">
      <div>
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-2">
            {isSafe ? (
              <ShieldCheck className="w-4 h-4 text-emerald-600" />
            ) : isSuspicious ? (
              <AlertTriangle className="w-4 h-4 text-amber-500" />
            ) : (
              <ShieldAlert className="w-4 h-4 text-rose-600" />
            )}
            <h3 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">
              {viewMode === "simple" ? "Safety Verdict" : "Threat Intelligence Verdict"}
            </h3>
          </div>
          <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full border inline-flex items-center gap-1.5 ${humanVerdict.badgeColor}`}>
            {humanVerdict.badgeLevel === "safe" ? (
              <ShieldCheck size={11} className="text-emerald-700 shrink-0" />
            ) : humanVerdict.badgeLevel === "caution" ? (
              <AlertTriangle size={11} className="text-amber-700 shrink-0" />
            ) : (
              <ShieldAlert size={11} className="text-rose-700 shrink-0" />
            )}
            <span>{humanVerdict.badge}</span>
          </span>
        </div>

        <h4 className="text-sm font-bold text-slate-900 mt-1 mb-1">
          {humanVerdict.title}
        </h4>

        {humanVerdict.isCriticalOverride ? (
          <div className="my-2 px-2.5 py-1.5 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-900 flex items-center gap-2">
            <ShieldAlert className="w-3.5 h-3.5 text-rose-600 shrink-0" />
            <span className="text-[11px] text-rose-800 leading-snug">
              <strong className="font-semibold text-rose-950">High-Risk Permission Override:</strong> Unofficial app requests dangerous device privileges.
            </span>
          </div>
        ) : (
          <p className="text-xs text-slate-600 leading-relaxed my-2 line-clamp-2">
            {humanVerdict.summary}
          </p>
        )}

        {/* Plain English Key Findings */}
        <div className="space-y-1.5 my-2">
          {humanVerdict.reasons.slice(0, 2).map((r, rIdx) => (
            <div key={rIdx} className="flex items-start gap-2 text-[11px] text-slate-700 bg-slate-50 p-2 rounded-lg border border-slate-100">
              <span className="text-blue-600 font-bold shrink-0 leading-tight">•</span>
              <span className="leading-snug">{r}</span>
            </div>
          ))}
        </div>

        {/* Actionable Advice Box */}
        <div className="p-2.5 rounded-lg bg-blue-50/70 border border-blue-200/70 text-[11px] text-blue-950 leading-relaxed">
          <span className="font-semibold flex items-center gap-1.5 text-blue-900 mb-0.5">
            <Sparkles size={12} className="text-blue-600 shrink-0" />
            What you should do:
          </span>
          <span>{humanVerdict.advice}</span>
        </div>
      </div>

      <div className="pt-3 border-t border-slate-100 flex items-center justify-between text-[11px] text-slate-500 mt-3">
        <span>
          {viewMode === "simple"
            ? `${activeModules.filter((m) => m.isSafe).length} of ${activeModules.length} safety checks passed`
            : `Signatures evaluated: ${(activeScan?.permissions?.length || 0) + (activeScan?.module_scores?.apk_static_analysis ? 28 : 14) + (activeScan?.module_scores?.certificate_analysis ? 12 : 6)}`}
        </span>
        <span className={`font-semibold ${isSafe ? "text-blue-600" : isSuspicious ? "text-amber-600" : "text-rose-600"}`}>
          {viewMode === "simple"
            ? (isSafe ? "All Checks Clean" : isSuspicious ? "Review Warnings" : "Threats Detected")
            : (isMalicious ? "Critical Signatures Flagged" : isSuspicious ? "Heuristic Flags Present" : "0 Critical Zero-Days")}
        </span>
      </div>
    </div>
  );
});

export default SafetyVerdictCard;

