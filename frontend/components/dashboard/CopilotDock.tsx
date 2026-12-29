"use client";
import React, { useRef, useEffect, useState } from "react";
import {
  Bot,
  Trash2,
  X,
  Send,
  RotateCw,
  Check,
  CheckCircle2,
  AlertCircle,
  Download,
  ShieldCheck,
  ChevronDown,
} from "lucide-react";
import { ScanResult } from "@/lib/types";
import { ChatMessage } from "@/lib/dashboardUtils";
import { ChatMarkdown } from "@/components/ChatMarkdown";

interface CopilotDockProps {
  isOpen: boolean;
  onClose: () => void;
  activeScan: ScanResult | null;
  chatMessages: ChatMessage[];
  copilotInput: string;
  setCopilotInput: (val: string) => void;
  onSendMessage: (text?: string) => void;
  onClearChat: () => void;
  isTyping: boolean;
  downloadProgress?: any;
}

export const CopilotDock = React.memo(function CopilotDock({
  isOpen,
  onClose,
  activeScan,
  chatMessages,
  copilotInput,
  setCopilotInput,
  onSendMessage,
  onClearChat,
  isTyping,
  downloadProgress,
}: CopilotDockProps) {
  const chatBottomRef = useRef<HTMLDivElement>(null);
  const [expandedStepsMap, setExpandedStepsMap] = useState<Record<string, boolean>>({});

  useEffect(() => {
    chatBottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [chatMessages, isTyping]);

  if (!isOpen) return null;

  return (
    <aside className="w-[380px] shrink-0 bg-white border-l border-slate-200 flex flex-col h-full z-20 overflow-hidden select-none">
      {/* Copilot Header */}
      <div className="h-14 px-4 border-b border-slate-200/80 flex items-center justify-between bg-slate-50/50 shrink-0">
        <div className="flex items-center gap-2.5">
          <div className="w-7 h-7 rounded-md bg-blue-600 text-white flex items-center justify-center">
            <Bot size={15} />
          </div>
          <div>
            <h2 className="text-xs font-bold text-slate-900 leading-none">Threat Copilot</h2>
            <p className="text-[10px] text-slate-400 font-mono mt-0.5">Gemini Security Engine</p>
          </div>
        </div>

        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={onClearChat}
            className="p-1 rounded text-slate-400 hover:text-slate-600 transition-colors cursor-pointer"
            title="Clear conversation"
          >
            <Trash2 size={13} />
          </button>
          <button
            type="button"
            onClick={onClose}
            className="p-1 rounded text-slate-400 hover:text-slate-600 transition-colors cursor-pointer"
            title="Close copilot"
          >
            <X size={14} />
          </button>
        </div>
      </div>

      {/* Active Context Banner */}
      {activeScan && (
        <div className="px-3.5 py-1.5 bg-slate-50 border-b border-slate-200/70 flex items-center justify-between text-[11px] shrink-0">
          <span className="text-slate-600 truncate max-w-[210px] font-medium flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-blue-500 shrink-0"></span>
            Target: <strong className="text-slate-900">{activeScan.app_name || activeScan.package_name}</strong>
          </span>
          <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold tracking-tight ${(activeScan.overall_risk_score ?? 0) < 30 ? "bg-emerald-50 text-emerald-700 border border-emerald-200" :
            (activeScan.overall_risk_score ?? 0) < 70 ? "bg-amber-50 text-amber-700 border border-amber-200" : "bg-rose-50 text-rose-700 border border-rose-200"
            }`}>
            {(activeScan.overall_risk_score ?? 0) < 30 ? "Safe" : (activeScan.overall_risk_score ?? 0) < 70 ? "Caution" : "High Risk"}
          </span>
        </div>
      )}

      {/* Chat Stream */}
      <div className="flex-1 overflow-y-auto overflow-x-hidden p-4 space-y-3.5 scrollbar-thin text-xs select-text">
        {chatMessages.map((msg) => (
          <div key={msg.id} className="space-y-1 max-w-full min-w-0">
            <div className={`flex items-start gap-2 max-w-full min-w-0 ${msg.sender === "user" ? "flex-row-reverse" : "flex-row"}`}>
              {msg.sender === "user" ? (
                <div className="w-5 h-5 rounded-full bg-slate-800 text-white flex items-center justify-center text-[9px] font-bold shrink-0 mt-0.5">
                  U
                </div>
              ) : (
                <div className="w-5 h-5 rounded-full bg-blue-50 border border-blue-200 text-blue-600 flex items-center justify-center shrink-0 mt-0.5">
                  <Bot size={11} />
                </div>
              )}

              <div
                className={`p-3 rounded-lg max-w-[85%] min-w-0 break-words [overflow-wrap:anywhere] leading-relaxed ${msg.sender === "user"
                  ? "bg-slate-900 text-white"
                  : "bg-slate-50 text-slate-800 border border-slate-200/80 shadow-sm"
                  }`}
              >
                <ChatMarkdown content={msg.text} isUser={msg.sender === "user"} />

                {msg.steps && msg.steps.length > 0 && (
                  <div className="mt-3 pt-2.5 border-t border-slate-200/80 space-y-1.5">
                    <button
                      type="button"
                      onClick={() => setExpandedStepsMap((prev) => ({ ...prev, [msg.id]: !prev[msg.id] }))}
                      className="w-full flex items-center justify-between text-[10px] font-semibold text-slate-600 hover:text-slate-900 transition-colors cursor-pointer py-0.5"
                    >
                      <span className="flex items-center gap-1.5">
                        <ShieldCheck size={12} className="text-emerald-600" />
                        <span>Forensic Pipeline ({msg.steps.length}/{msg.steps.length} Stages)</span>
                      </span>
                      <ChevronDown
                        size={12}
                        className={`text-slate-400 transition-transform duration-200 ${expandedStepsMap[msg.id] ? "rotate-180" : ""
                          }`}
                      />
                    </button>

                    {expandedStepsMap[msg.id] && (
                      <div className="space-y-1 pt-1 animate-in fade-in duration-200">
                        {msg.steps.map((st, idx) => (
                          <div
                            key={idx}
                            className="flex items-center justify-between gap-1.5 text-[10px] bg-white border border-slate-200/70 rounded-md px-2 py-1 font-mono"
                          >
                            <span className="flex items-center gap-1.5 text-slate-700 truncate">
                              <Check size={11} className="text-emerald-600 shrink-0" />
                              <span className="truncate">{st.title}</span>
                            </span>
                            <span className="text-[9px] text-emerald-700 bg-emerald-50 px-1 py-0.5 rounded font-semibold shrink-0">
                              {st.status || "completed"}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
            <div className={`text-[9px] text-slate-400 font-mono px-7 ${msg.sender === "user" ? "text-right" : "text-left"}`}>
              {msg.timestamp}
            </div>
          </div>
        ))}

        {/* Real-Time Live APK Download Progression */}
        {downloadProgress && downloadProgress.visible && (
          <div className="flex items-start gap-2 max-w-full min-w-0 animate-in fade-in slide-in-from-bottom-2 duration-200">
            <div className="w-5 h-5 rounded-full bg-blue-50 border border-blue-200 text-blue-600 flex items-center justify-center shrink-0 mt-0.5">
              <Bot size={11} />
            </div>

            <div className="w-full max-w-[88%] p-3.5 rounded-xl bg-slate-900 text-white shadow-md border border-slate-800 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <div
                    className={`w-6 h-6 rounded-md flex items-center justify-center shrink-0 ${downloadProgress.status === "completed"
                      ? "bg-emerald-500/20 text-emerald-400 border border-emerald-500/30"
                      : downloadProgress.status === "error"
                        ? "bg-rose-500/20 text-rose-400 border border-rose-500/30"
                        : downloadProgress.status === "analyzing"
                          ? "bg-indigo-500/20 text-indigo-400 border border-indigo-500/30"
                          : "bg-blue-500/20 text-blue-400 border border-blue-500/30"
                      }`}
                  >
                    {downloadProgress.status === "completed" ? (
                      <CheckCircle2 size={13} className="text-emerald-400" />
                    ) : downloadProgress.status === "error" ? (
                      <AlertCircle size={13} className="text-rose-400" />
                    ) : downloadProgress.status === "analyzing" ? (
                      <RotateCw size={13} className="text-indigo-400 animate-spin" />
                    ) : (
                      <Download size={13} className="text-blue-400 animate-bounce" />
                    )}
                  </div>
                  <div className="min-w-0">
                    <span className="text-[11px] font-bold text-slate-100 tracking-tight block truncate">
                      {downloadProgress.status === "completed"
                        ? "APK Ingestion Complete"
                        : downloadProgress.status === "analyzing"
                          ? "Decompiling Bytecode"
                          : downloadProgress.status === "error"
                            ? "Download Interrupted"
                            : "Streaming Direct APK"}
                    </span>
                    <span className="text-[9px] font-mono text-slate-400 block leading-tight">
                      Sandbox Secure Pipe
                    </span>
                  </div>
                </div>

                <span
                  className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold tracking-tight shrink-0 border ${downloadProgress.status === "completed"
                    ? "bg-emerald-500/20 text-emerald-300 border-emerald-500/30"
                    : downloadProgress.status === "error"
                      ? "bg-rose-500/20 text-rose-300 border-rose-500/30"
                      : "bg-blue-500/20 text-blue-300 border-blue-500/30"
                    }`}
                >
                  {downloadProgress.percent}%
                </span>
              </div>

              {/* Progress Bar */}
              <div className="space-y-1">
                <div className="h-2 w-full bg-slate-800 rounded-full overflow-hidden p-0.5 border border-slate-700/60 relative">
                  <div
                    className={`h-full rounded-full transition-all duration-300 ease-out relative ${downloadProgress.status === "completed"
                      ? "bg-emerald-500"
                      : downloadProgress.status === "error"
                        ? "bg-rose-500"
                        : "bg-gradient-to-r from-blue-500 via-indigo-500 to-cyan-400"
                      }`}
                    style={{ width: `${Math.max(5, downloadProgress.percent)}%` }}
                  />
                </div>

                <div className="flex items-center justify-between text-[10px] font-mono text-slate-300 px-0.5 pt-0.5">
                  <span className="truncate max-w-[190px]" title={downloadProgress.message}>
                    {downloadProgress.message}
                  </span>
                  {downloadProgress.downloadedMb !== undefined && downloadProgress.downloadedMb > 0 && (
                    <span className="text-slate-400 shrink-0 ml-1.5 font-semibold">
                      {downloadProgress.downloadedMb} MB
                      {downloadProgress.totalMb ? ` / ${downloadProgress.totalMb} MB` : ""}
                    </span>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}

        {isTyping && (!downloadProgress || !downloadProgress.visible) && (
          <div className="flex items-center gap-2 text-slate-400 text-xs italic pl-7">
            <RotateCw className="w-3 h-3 animate-spin text-blue-600" />
            <span>Analyzing threat telemetry...</span>
          </div>
        )}
        <div ref={chatBottomRef} />
      </div>

      {/* Suggested Prompts */}
      {(() => {
        const lastMsg = chatMessages[chatMessages.length - 1];
        const prompts = (lastMsg?.suggestions && lastMsg.suggestions.length > 0)
          ? lastMsg.suggestions.slice(0, 2)
          : [
            `Is ${activeScan?.app_name || "this app"} safe to install?`,
            "What permissions look dangerous?",
          ];
        return prompts.length > 0 ? (
          <div className="px-3 py-2 bg-slate-50 border-t border-slate-100 flex flex-wrap gap-1.5 shrink-0">
            {prompts.map((sug, idx) => (
              <button
                key={idx}
                type="button"
                onClick={() => onSendMessage(sug)}
                className="text-[10px] font-medium text-slate-600 hover:text-slate-900 bg-white border border-slate-200 hover:border-slate-300 px-2 py-0.5 rounded cursor-pointer truncate max-w-full"
              >
                {sug}
              </button>
            ))}
          </div>
        ) : null;
      })()}

      {/* Input Box */}
      <div className="p-3 border-t border-slate-200 bg-white shrink-0">
        <div className="flex items-center gap-2 px-2.5 py-1.5 rounded-lg border border-slate-200 bg-slate-50 focus-within:bg-white focus-within:border-blue-500 transition-colors">
          <input
            type="text"
            value={copilotInput}
            onChange={(e) => setCopilotInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                onSendMessage();
              }
            }}
            placeholder={activeScan ? `Ask about ${activeScan.app_name || activeScan.package_name || "this app"}...` : "Ask a question..."}
            className="flex-1 bg-transparent text-xs text-slate-900 placeholder:text-slate-400 focus:outline-none"
          />
          <button
            type="button"
            onClick={() => onSendMessage()}
            disabled={!copilotInput.trim()}
            className="p-1 rounded bg-blue-600 hover:bg-blue-700 disabled:opacity-40 text-white cursor-pointer"
          >
            <Send size={12} />
          </button>
        </div>
      </div>
    </aside>
  );
});

export default CopilotDock;

