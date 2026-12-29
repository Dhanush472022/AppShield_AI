"use client";
import React from "react";
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  ChevronRight,
} from "lucide-react";
import { ProcessedModule } from "@/lib/dashboardUtils";

interface ForensicGridProps {
  processedModules: ProcessedModule[];
  viewMode: "simple" | "technical";
  onSelectModule: (mod: ProcessedModule) => void;
  onToggleViewMode: (mode: "simple" | "technical") => void;
}

export const ForensicGrid = React.memo(function ForensicGrid({
  processedModules,
  viewMode,
  onSelectModule,
  onToggleViewMode,
}: ForensicGridProps) {
  return (
    <div className="space-y-3 pt-2">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">
            {viewMode === "simple" ? "Detailed Safety Checks" : "Forensic Inspection Engines"}
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            {viewMode === "simple"
              ? "Click any check to see an easy-to-understand explanation"
              : `${processedModules.length} real-time analyzers evaluating decompiled bytecode, signatures, and runtime permissions`}
          </p>
        </div>

        {/* View Mode Switcher */}
        <div className="flex items-center bg-slate-100 p-0.5 rounded-lg border border-slate-200 text-xs shrink-0 self-start sm:self-auto select-none">
          <button
            type="button"
            onClick={() => onToggleViewMode("simple")}
            className={`px-3 py-1 rounded-md text-xs font-semibold transition-all cursor-pointer ${
              viewMode === "simple"
                ? "bg-white text-blue-700 shadow-sm"
                : "text-slate-600 hover:text-slate-900"
            }`}
          >
            Simple View
          </button>
          <button
            type="button"
            onClick={() => onToggleViewMode("technical")}
            className={`px-3 py-1 rounded-md text-xs font-medium transition-all cursor-pointer ${
              viewMode === "technical"
                ? "bg-white text-blue-700 shadow-sm font-semibold"
                : "text-slate-600 hover:text-slate-900"
            }`}
          >
            Technical Details
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        {processedModules.map((mod) => {
          const isSkipped = Boolean(mod.skipped);
          const isCardSafe = !isSkipped && mod.statusBadge === "safe";
          const isCardCaution = !isSkipped && mod.statusBadge === "caution";
          const badgeStyle = isSkipped
            ? "bg-slate-100 text-slate-500 border-slate-200"
            : isCardSafe
            ? "bg-emerald-50 text-emerald-700 border-emerald-200/70"
            : isCardCaution
            ? "bg-amber-50 text-amber-700 border-amber-200/70"
            : "bg-rose-50 text-rose-700 border-rose-200/70";
          const badgeIcon = isSkipped ? (
            <span className="text-[10px] font-mono font-semibold">SKIP</span>
          ) : isCardSafe ? (
            <ShieldCheck size={13} className="text-emerald-600 shrink-0" />
          ) : isCardCaution ? (
            <AlertTriangle size={12} className="text-amber-600 shrink-0" />
          ) : (
            <ShieldAlert size={13} className="text-rose-600 shrink-0" />
          );
          const badgeTitle = isSkipped
            ? "Skipped"
            : isCardSafe
            ? "Safe"
            : isCardCaution
            ? "Caution"
            : "High Risk";

          return (
            <div
              key={mod.id}
              onClick={() => onSelectModule(mod)}
              className="bg-white border border-slate-200/90 hover:border-blue-400 hover:shadow-md rounded-xl p-4 flex flex-col justify-between transition-all cursor-pointer shadow-card group content-auto optimize-gpu"
            >
              <div>
                <div className="flex items-center justify-between mb-2">
                  <div className="flex items-center gap-2">
                    <div className="p-1 rounded-md bg-slate-100 text-slate-700 group-hover:bg-blue-50 group-hover:text-blue-600 transition-colors">
                      {mod.icon}
                    </div>
                    <span className="text-xs font-semibold text-slate-900">
                      {viewMode === "simple" ? mod.name : mod.technicalName}
                    </span>
                  </div>
                  <span
                    className={`inline-flex items-center justify-center min-w-[24px] h-6 px-1.5 rounded-md border text-xs cursor-help select-none shrink-0 ${badgeStyle}`}
                    title={isSkipped ? "Excluded in custom scan scope" : viewMode === "simple" ? badgeTitle : `Score: ${mod.score}/100 (${badgeTitle})`}
                  >
                    {isSkipped ? "Skipped" : viewMode === "simple" ? badgeIcon : `${mod.score}/100`}
                  </span>
                </div>

                <p className="text-[11px] text-slate-600 leading-snug line-clamp-2 mt-1">
                  {viewMode === "simple" ? mod.simpleStatus : mod.statusText}
                </p>
              </div>

              <div className="mt-3 pt-2 border-t border-slate-100 flex items-center justify-between text-[11px] text-blue-600 font-semibold group-hover:text-blue-700 transition-colors">
                <span>{viewMode === "simple" ? "View explanation" : "Inspect Telemetry"}</span>
                <ChevronRight size={13} className="group-hover:translate-x-0.5 transition-transform" />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
});

export default ForensicGrid;

