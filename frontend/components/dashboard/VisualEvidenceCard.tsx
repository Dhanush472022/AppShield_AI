"use client";
import React, { useState } from "react";
import { Check, AlertTriangle } from "lucide-react";
import { ScanResult } from "@/lib/types";
import { ProcessedModule } from "@/lib/dashboardUtils";

interface VisualEvidenceCardProps {
  activeScan: ScanResult;
  viewMode: "simple" | "technical";
  processedModules: ProcessedModule[];
  onOpenLightbox: (imageSrc: string) => void;
}

export const VisualEvidenceCard = React.memo(function VisualEvidenceCard({
  activeScan,
  viewMode,
  processedModules,
  onOpenLightbox,
}: VisualEvidenceCardProps) {
  const [screenshotGridRows, setScreenshotGridRows] = useState<2 | 3>(2);
  const [failedImages, setFailedImages] = useState<Record<number, boolean>>({});
  const iconModule = processedModules.find((m) => m.id === "icon");

  React.useEffect(() => {
    setFailedImages({});
  }, [activeScan?.scan_id]);

  const rawScreenshots = activeScan.screenshots || [];
  const validIndices = rawScreenshots
    .map((_, idx) => idx)
    .filter((idx) => !failedImages[idx]);

  if (validIndices.length === 0) {
    return null;
  }

  return (
    <div className="bg-white border border-slate-200/90 rounded-xl p-5 shadow-card flex flex-col justify-between min-w-0 overflow-hidden transition-all">
      <div className="min-w-0 w-full flex-1 flex flex-col justify-between">
        <div className="flex items-center justify-between mb-2">
          <h3 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">
            {viewMode === "simple" ? "Screenshots & Visuals" : "Decompiled UI Frames"}
          </h3>
          <div className="flex items-center gap-2">
            {validIndices.length >= 6 && (
              <div className="inline-flex rounded-md bg-slate-100 p-0.5 border border-slate-200/80 text-[10px] font-mono">
                <button
                  type="button"
                  onClick={() => setScreenshotGridRows(2)}
                  className={`px-1.5 py-0.5 rounded transition-colors ${screenshotGridRows === 2 ? "bg-white font-bold text-blue-600 shadow-sm" : "text-slate-500 hover:text-slate-800"
                    }`}
                  title="3×2 Grid: 6 frames visible at a time"
                >
                  3×2
                </button>
                <button
                  type="button"
                  onClick={() => setScreenshotGridRows(3)}
                  className={`px-1.5 py-0.5 rounded transition-colors ${screenshotGridRows === 3 ? "bg-white font-bold text-blue-600 shadow-sm" : "text-slate-500 hover:text-slate-800"
                    }`}
                  title="3×3 Grid: 9 frames visible at a time"
                >
                  3×3
                </button>
              </div>
            )}
            <span className="text-[11px] text-slate-400 font-mono">
              {validIndices.length} Frames
            </span>
          </div>
        </div>

        <div className="relative w-full min-w-0 my-auto py-1">
          <div
            className={`grid gap-2 overflow-x-auto overflow-y-hidden max-w-full pb-2 scrollbar-thin scrollbar-thumb-slate-200 hover:scrollbar-thumb-slate-300 scrollbar-track-transparent snap-x ${screenshotGridRows === 3 && validIndices.length >= 6
              ? "grid-rows-3 grid-flow-col auto-cols-max"
              : validIndices.length >= 4
                ? "grid-rows-2 grid-flow-col auto-cols-max"
                : "grid-rows-1 grid-flow-col auto-cols-max"
              }`}
          >
            {validIndices.map((sIdx, displayIdx) => {
              const shot = rawScreenshots[sIdx];
              return (
                <div
                  key={sIdx}
                  onClick={() => onOpenLightbox(shot)}
                  className={`${screenshotGridRows === 3 && validIndices.length >= 6
                    ? "w-[72px] h-[92px] sm:w-[80px] sm:h-[100px]"
                    : validIndices.length >= 4
                      ? "w-20 h-28 sm:w-24 sm:h-32"
                      : "w-24 h-36"
                    } rounded-lg overflow-hidden border border-slate-200/90 shrink-0 cursor-pointer hover:border-blue-500 hover:shadow-md transition-all shadow-sm snap-start group relative bg-slate-50`}
                  title={`Screenshot ${displayIdx + 1} of ${validIndices.length} (Click to enlarge)`}
                >
                  <img
                    src={shot}
                    alt={`Preview ${displayIdx + 1}`}
                    className="w-full h-full object-cover group-hover:scale-105 transition-transform duration-200"
                    loading="lazy"
                    decoding="async"
                    referrerPolicy="no-referrer"
                    onError={() => {
                      setFailedImages((prev) => ({ ...prev, [sIdx]: true }));
                    }}
                  />
                  <span className="absolute bottom-1 right-1 bg-black/60 backdrop-blur-sm text-white text-[8px] font-mono px-1 py-0.5 rounded opacity-80">
                    {displayIdx + 1}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      <div className="pt-3 border-t border-slate-100 flex items-center justify-between text-[11px] text-slate-500 mt-3">
        <span>Icon comparison:</span>
        <span className={`font-semibold inline-flex items-center gap-1 ${iconModule?.isSafe ? "text-emerald-600" : "text-amber-600"}`}>
          {iconModule?.isSafe ? (
            <>
              <Check size={11} className="shrink-0" />
              <span>Original Icon</span>
            </>
          ) : (
            <>
              <AlertTriangle size={11} className="shrink-0" />
              <span>Similar to Known App</span>
            </>
          )}
        </span>
      </div>
    </div>
  );
});

export default VisualEvidenceCard;

