"use client";
import React from "react";
import {
  Shield,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Copy,
  Check,
  Info,
} from "lucide-react";
import { ScanResult } from "@/lib/types";
import { ModelTelemetryInfo } from "@/lib/dashboardUtils";

interface DossierHeroCardProps {
  activeScan: ScanResult;
  activeModelMeta: ModelTelemetryInfo;
  onCopyHash: (hash: string) => void;
  copiedHash?: string | null;
}

export const DossierHeroCard = React.memo(function DossierHeroCard({
  activeScan,
  activeModelMeta,
  onCopyHash,
  copiedHash,
}: DossierHeroCardProps) {
  const [iconError, setIconError] = React.useState(false);

  React.useEffect(() => {
    setIconError(false);
  }, [activeScan?.scan_id, activeScan?.app_icon]);

  const overallScore = Number((activeScan.overall_risk_score ?? 0).toFixed(1));
  const isCriticalOverride = Boolean(activeScan.critical_override);
  const isSafe = !isCriticalOverride && overallScore < 30;
  const isSuspicious = !isCriticalOverride && overallScore >= 30 && overallScore < 70;

  const riskBadgeClass = isSafe
    ? "border-emerald-200 bg-emerald-50 text-emerald-700"
    : isSuspicious
    ? "border-amber-200 bg-amber-50 text-amber-700"
    : "border-rose-200 bg-rose-50 text-rose-700";

  const riskTitle = isSafe
    ? "Low Risk Profile"
    : isSuspicious
    ? "Moderate Risk Profile"
    : "Critical Threat Profile";

  const riskIcon = isSafe ? (
    <ShieldCheck size={14} className="text-emerald-600" />
  ) : isSuspicious ? (
    <AlertTriangle size={14} className="text-amber-600" />
  ) : (
    <ShieldAlert size={14} className="text-rose-600" />
  );

  return (
    <div className="bg-white border border-slate-200/90 rounded-xl p-5 shadow-card flex flex-col lg:flex-row lg:items-center justify-between gap-5 transition-all">
      {/* App Metadata */}
      <div className="flex items-center gap-4">
        {activeScan.app_icon && !iconError ? (
          <img
            src={activeScan.app_icon}
            alt={activeScan.app_name}
            loading="eager"
            decoding="async"
            referrerPolicy="no-referrer"
            onError={() => setIconError(true)}
            className="w-14 h-14 rounded-xl object-cover border border-slate-200 shrink-0"
          />
        ) : (
          <div className="w-14 h-14 rounded-xl bg-slate-900 text-white flex items-center justify-center font-bold text-lg shrink-0">
            {(activeScan.app_name || "AP").slice(0, 2).toUpperCase()}
          </div>
        )}

        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <h1 className="text-base font-bold text-slate-900 tracking-tight">
              {activeScan.app_name || activeScan.package_name}
            </h1>
            <span
              className={`inline-flex items-center justify-center w-6 h-6 rounded-md border text-xs cursor-help select-none shrink-0 ${riskBadgeClass}`}
              title={riskTitle}
            >
              {riskIcon}
            </span>
          </div>

          <div className="flex items-center gap-2 text-xs text-slate-500 font-mono">
            <span>{activeScan.package_name}</span>
            {activeScan.sha256 && (
              <button
                type="button"
                onClick={() => onCopyHash(activeScan.sha256!)}
                className="text-slate-400 hover:text-slate-700 transition-colors cursor-pointer"
                title="Copy SHA-256 fingerprint"
              >
                {copiedHash === activeScan.sha256 ? (
                  <Check size={11} className="text-emerald-600" />
                ) : (
                  <Copy size={11} />
                )}
              </button>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <span className="text-[11px] font-mono text-slate-600 bg-slate-100 px-2 py-0.5 rounded border border-slate-200/60">
              {activeScan.category || "Application"}
            </span>
            <span className="text-[11px] font-mono text-slate-600 bg-slate-100 px-2 py-0.5 rounded border border-slate-200/60">
              v{activeScan.version || "1.0.0"}
            </span>
            <span className="text-[11px] text-slate-500 font-medium">
              {activeScan.input_type === "apk_url"
                ? "Sideloaded APK Link"
                : activeScan.input_type === "apk_upload"
                ? "Uploaded APK File"
                : "Google Play Store"}
            </span>
            {(activeScan.input_type === "apk_url" || activeScan.input_type === "apk_upload") && (
              <span
                className="text-[10px] text-emerald-700 bg-emerald-50 border border-emerald-200/80 px-2 py-0.5 rounded flex items-center gap-1 font-medium"
                title="Scanned in isolated temporary sandbox and safely purged"
              >
                <Check size={11} className="text-emerald-600 shrink-0" />
                <span>Scanned safely in secure sandbox</span>
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Quick Metric Telemetry Grid */}
      <div className="flex flex-wrap items-center gap-4 sm:gap-5 xl:gap-6 border-t lg:border-t-0 lg:border-l border-slate-200 pt-4 lg:pt-0 lg:pl-5 xl:pl-6 shrink-0">
        <div>
          <div className="text-[10px] uppercase font-semibold text-slate-400 tracking-wider">
            Risk Score
          </div>
          <div className="flex items-baseline gap-1 mt-0.5">
            <span className={`text-2xl font-bold font-mono ${isSafe ? "text-emerald-600" : isSuspicious ? "text-amber-600" : "text-rose-600"}`}>
              {overallScore.toFixed(1)}
            </span>
            <span className="text-xs text-slate-400">/ 100</span>
          </div>
          <div
            className={`text-[10px] font-semibold mt-0.5 ${isSafe ? "text-emerald-600" : isSuspicious ? "text-amber-600" : "text-rose-600"}`}
            title={isCriticalOverride ? "Elevated to High Risk: Unofficial app requesting dangerous permissions" : undefined}
          >
            {isSafe ? "Low Risk" : isSuspicious ? "Moderate Risk" : "Critical Threat"}
          </div>
        </div>

        {/* AI Certainty */}
        <div>
          <div className="flex items-center gap-1 text-[10px] uppercase font-semibold text-slate-400 tracking-wider">
            <span>AI Certainty</span>
            <span
              className="cursor-help text-slate-400 hover:text-slate-600 transition-colors"
              title={`Confidence level in classification based on observed feature vector. Model benchmark accuracy: ${activeModelMeta.benchmarkAcc || "99.65%"}`}
            >
              <Info size={11} />
            </span>
          </div>
          {(() => {
            const defaultAccNum = parseFloat(activeModelMeta.benchmarkAcc) || 99.65;
            const effectiveConfidence = activeScan.confidence !== undefined && activeScan.confidence !== null
              ? activeScan.confidence
              : defaultAccNum;
            return (
              <>
                <div className="flex items-baseline gap-1 mt-0.5">
                  <span className="text-2xl font-bold font-mono text-slate-800">
                    {activeScan.confidence !== undefined && activeScan.confidence !== null
                      ? `${activeScan.confidence}%`
                      : activeModelMeta.benchmarkAcc || "99.65%"}
                  </span>
                </div>
                <div
                  className={`text-[10px] font-semibold mt-0.5 flex items-center gap-1 ${
                    effectiveConfidence >= 80
                      ? "text-emerald-600"
                      : effectiveConfidence >= 60
                      ? "text-amber-600"
                      : "text-slate-500"
                  }`}
                >
                  {effectiveConfidence >= 80 ? (
                    <>
                      <Check size={11} className="shrink-0 text-emerald-600" />
                      <span>High Certainty</span>
                    </>
                  ) : effectiveConfidence >= 60 ? (
                    <>
                      <span className="w-1.5 h-1.5 rounded-full bg-amber-500 shrink-0" />
                      <span>Moderate Certainty</span>
                    </>
                  ) : (
                    <>
                      <span className="w-1.5 h-1.5 rounded-full bg-slate-400 shrink-0" />
                      <span>Borderline Call</span>
                    </>
                  )}
                </div>
              </>
            );
          })()}
        </div>

        {/* Active ML Classifier Model */}
        <div className="min-w-0 max-w-[130px] sm:max-w-[155px] xl:max-w-[180px]">
          <div className="flex items-center gap-1 text-[10px] uppercase font-semibold text-slate-400 tracking-wider">
            <span className="truncate">ML Model</span>
            <span
              className="cursor-help text-slate-400 hover:text-slate-600 transition-colors shrink-0"
              title={`${activeModelMeta.name} (${activeModelMeta.family}) — ${activeModelMeta.description} Base benchmark accuracy: ${activeModelMeta.benchmarkAcc}.`}
            >
              <Info size={11} />
            </span>
          </div>
          <div className="flex items-baseline gap-1 mt-0.5">
            <span
              className={`font-bold font-sans text-slate-800 tracking-tight leading-tight truncate block ${
                activeModelMeta.shortName.length > 13
                  ? "text-base sm:text-lg"
                  : activeModelMeta.shortName.length > 8
                  ? "text-lg sm:text-xl"
                  : "text-xl sm:text-2xl"
              }`}
              title={activeModelMeta.name}
            >
              {activeModelMeta.shortName}
            </span>
          </div>
          <div
            className="text-[10px] font-semibold text-blue-600 mt-0.5 flex items-center gap-1 truncate"
            title={activeModelMeta.family}
          >
            <span className="w-1.5 h-1.5 rounded-full bg-blue-500 shrink-0" />
            <span className="truncate">{activeModelMeta.family}</span>
          </div>
        </div>
      </div>
    </div>
  );
});

export default DossierHeroCard;

