"use client";
import React from "react";
import { Shield, X, Plus } from "lucide-react";
import { ScanResult } from "@/lib/types";

interface WorkspaceTabsProps {
  openTabIds: string[];
  activeScanId: string | null;
  scans: Record<string, ScanResult>;
  onSelectTab: (id: string) => void;
  onCloseTab: (id: string, e: React.MouseEvent) => void;
  onNewScan?: () => void;
}

export const WorkspaceTabs = React.memo(function WorkspaceTabs({
  openTabIds,
  activeScanId,
  scans,
  onSelectTab,
  onCloseTab,
  onNewScan,
}: WorkspaceTabsProps) {
  const renderedTabs = React.useMemo(() => {
    if (!Array.isArray(openTabIds) || openTabIds.length === 0) return [];

    const activeScan = activeScanId ? scans[activeScanId] : null;
    const activePkg = (activeScan?.package_name || "").trim().toLowerCase();
    const activeName = (activeScan?.app_name || "").trim().toLowerCase();

    const seenPkgs = new Set<string>();
    const seenNames = new Set<string>();
    const seenIds = new Set<string>();
    const result: string[] = [];

    for (const tabId of openTabIds) {
      if (!tabId || seenIds.has(tabId)) continue;
      seenIds.add(tabId);

      const tabScan = scans[tabId];
      if (tabScan) {
        const pkg = (tabScan.package_name || "").trim().toLowerCase();
        const name = (tabScan.app_name || "").trim().toLowerCase();

        // If this tab represents the same app as the active tab, but isn't the active tab itself, skip it
        if (tabId !== activeScanId) {
          if (activePkg && pkg && activePkg === pkg) continue;
          if (activeName && name && activeName === name) continue;
        }

        // Skip if app was already encountered in an earlier tab
        if (pkg && seenPkgs.has(pkg)) continue;
        if (name && seenNames.has(name)) continue;

        if (pkg) seenPkgs.add(pkg);
        if (name) seenNames.add(name);
      }
      result.push(tabId);
    }
    return result;
  }, [openTabIds, scans, activeScanId]);

  if (renderedTabs.length <= 1 && !renderedTabs.length) {
    return null;
  }

  return (
    <div className="h-9 bg-slate-100/70 border-b border-slate-200/80 flex items-center px-3 gap-1 overflow-x-auto scrollbar-none select-none">
      {renderedTabs.map((tabId) => {
        const tabScan = scans[tabId];
        if (!tabScan) return null;
        const isActive = tabId === activeScanId;
        const tabScore = Number((tabScan.overall_risk_score ?? 0).toFixed(1));
        const isTabCritical = Boolean(tabScan.critical_override);
        const tabSafe = !isTabCritical && tabScore < 30;
        const tabCaution = !isTabCritical && tabScore >= 30 && tabScore < 70;

        return (
          <div
            key={tabId}
            onClick={() => onSelectTab(tabId)}
            className={`group flex items-center gap-2 px-2.5 py-1 text-xs cursor-pointer transition-colors rounded-md ${
              isActive
                ? "bg-white text-slate-900 font-semibold border border-slate-200 shadow-sm"
                : "text-slate-500 hover:text-slate-800 hover:bg-slate-200/50"
            }`}
          >
            {tabScan.app_icon ? (
              <img src={tabScan.app_icon} alt="" loading="lazy" decoding="async" referrerPolicy="no-referrer" className="w-3.5 h-3.5 rounded object-cover shrink-0" />
            ) : (
              <Shield className="w-3.5 h-3.5 text-blue-600 shrink-0" />
            )}
            <span className="truncate max-w-[130px] text-[11px]">
              {tabScan.app_name || tabScan.package_name}
            </span>
            <span
              className={`text-[9px] px-1 py-0.5 rounded font-mono font-bold ${
                tabSafe
                  ? "bg-emerald-50 text-emerald-700"
                  : tabCaution
                  ? "bg-amber-50 text-amber-700"
                  : "bg-rose-50 text-rose-700"
              }`}
            >
              {tabScore.toFixed(1)}
            </span>
            <button
              type="button"
              onClick={(e) => onCloseTab(tabId, e)}
              className="text-slate-400 hover:text-slate-700 p-0.5 rounded opacity-60 group-hover:opacity-100 transition-opacity"
              title="Close Tab"
            >
              <X className="w-3 h-3" />
            </button>
          </div>
        );
      })}

      {onNewScan && (
        <button
          type="button"
          onClick={onNewScan}
          className="text-slate-400 hover:text-slate-700 hover:bg-slate-200/50 p-1 rounded-md transition-colors text-xs flex items-center gap-1 font-medium ml-1"
          title="Open New Scan"
        >
          <Plus className="w-3.5 h-3.5" />
          <span className="text-[10px] hidden sm:inline">New Dossier</span>
        </button>
      )}
    </div>
  );
});

export default WorkspaceTabs;

