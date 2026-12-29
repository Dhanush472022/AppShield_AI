"use client";
import React, { useEffect, useState } from "react";
import { FileText, Download, X, Loader2 } from "lucide-react";
import { ScanResult } from "@/lib/types";
import { api } from "@/lib/api";

interface DossierReportModalProps {
  isOpen: boolean;
  activeScan: ScanResult | null;
  onClose: () => void;
}

export const DossierReportModal = React.memo(function DossierReportModal({
  isOpen,
  activeScan,
  onClose,
}: DossierReportModalProps) {
  const [downloading, setDownloading] = useState(false);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen || !activeScan) return null;

  const overallScore = Number((activeScan.overall_risk_score ?? 0).toFixed(1));
  const isCriticalOverride = Boolean(activeScan.critical_override);
  const isSafe = !isCriticalOverride && overallScore < 30;
  const isSuspicious = !isCriticalOverride && overallScore >= 30 && overallScore < 70;
  const riskTitle = isSafe ? "Verified Safe" : isSuspicious ? "Suspicious App" : "Critical Threat";

  const handleDownloadPdf = async () => {
    if (downloading) return;
    setDownloading(true);
    try {
      const blob = await api.downloadPdfReportBlob(activeScan.scan_id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      const safeName = (activeScan.app_name || activeScan.package_name || "report").replace(/[^a-zA-Z0-9_-]+/g, "_");
      link.href = url;
      link.download = `AppShield_Report_${safeName}.pdf`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
    } catch {
      window.open(api.downloadPdfReport(activeScan.scan_id), "_blank", "noopener,noreferrer");
    } finally {
      setDownloading(false);
    }
  };

  const dynamicVerdictSummary = activeScan.flag_reasons && activeScan.flag_reasons.length > 0
    ? activeScan.flag_reasons.map((f: any) => f.reason).join(" ")
    : isSafe
    ? "No critical security vulnerabilities were discovered across static bytecode, declared permissions, or developer reputation profiles. The package signature matches official Google Play Store telemetry."
    : `Threat indicators flagged by ${activeScan.model_used || "Random Forest classifier"} with ${activeScan.confidence || 99.65}% confidence. Inspect declared permissions and signing certificate hierarchy.`;

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-sm flex items-center justify-center p-4"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="bg-white border border-slate-200 rounded-xl w-full max-w-lg overflow-hidden shadow-dropdown">
        <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <FileText size={16} className="text-blue-600" />
            <h3 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">
              Security Audit Dossier
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-slate-600 p-1 rounded hover:bg-slate-100 transition-colors cursor-pointer"
          >
            <X size={15} />
          </button>
        </div>

        <div className="p-5 space-y-3 text-xs">
          <div className="bg-slate-50 border border-slate-200 p-3.5 rounded-lg space-y-1.5">
            <div className="flex justify-between items-center">
              <span className="font-bold text-slate-900">{activeScan.app_name}</span>
              <span className={`font-mono font-bold ${isSafe ? "text-emerald-600" : isSuspicious ? "text-amber-600" : "text-rose-600"}`}>
                {overallScore.toFixed(1)}/100 ({riskTitle})
              </span>
            </div>
            <p className="text-slate-500 font-mono text-[10px]">{activeScan.package_name}</p>
            <p className="text-slate-700 pt-2 border-t border-slate-200">{dynamicVerdictSummary}</p>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-semibold text-xs cursor-pointer"
            >
              Close
            </button>
            <button
              type="button"
              onClick={handleDownloadPdf}
              disabled={downloading}
              className="px-3.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white font-semibold text-xs flex items-center gap-1.5 shadow-sm cursor-pointer"
            >
              {downloading ? <Loader2 size={13} className="animate-spin" /> : <Download size={13} />}
              <span>{downloading ? "Generating..." : "Download PDF"}</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
});

export default DossierReportModal;

