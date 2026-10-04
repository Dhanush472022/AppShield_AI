"use client";
import { useRef, useState } from "react";
import { UploadCloud, FileText, Trash2, ExternalLink } from "lucide-react";
import { api } from "@/lib/api";

export interface DatasetModuleInfo {
  key: string;
  title: string;
  description: string;
  expectedFormat: string;
  sources: { name: string; url: string; note: string }[];
}

export default function DatasetUploadCard({
  info,
  files,
  onChanged,
}: {
  info: DatasetModuleInfo;
  files: string[];
  onChanged: () => void;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleFile(file: File) {
    setUploading(true);
    setError(null);
    try {
      await api.uploadDataset(info.key, file);
      onChanged();
    } catch (e: any) {
      setError(e.message || "Upload failed");
    } finally {
      setUploading(false);
    }
  }

  return (
    <div className="panel p-5 flex flex-col justify-between">
      <div>
        <div className="flex items-start justify-between mb-2">
          <h3 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">{info.title}</h3>
          <span className="font-mono text-[10px] font-semibold bg-blue-50 text-blue-700 border border-blue-200/80 px-2 py-0.5 rounded">
            /datasets/{info.key}/raw
          </span>
        </div>
        <p className="text-xs text-slate-600 leading-relaxed mb-2">{info.description}</p>
        <p className="text-[11px] font-mono text-slate-500 mb-4">Expected format: <span className="text-slate-700 font-semibold">{info.expectedFormat}</span></p>

        <div
          onClick={() => inputRef.current?.click()}
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => {
            e.preventDefault();
            if (e.dataTransfer.files[0]) handleFile(e.dataTransfer.files[0]);
          }}
          className="p-5 text-center cursor-pointer rounded-lg bg-slate-50 border border-dashed border-slate-300 hover:border-blue-500 hover:bg-white transition-all group"
        >
          <UploadCloud size={20} className="mx-auto text-slate-400 group-hover:text-blue-600 mb-1.5 transition-colors" />
          <p className="text-xs font-semibold text-slate-800">{uploading ? "Uploading..." : "Click or drag a file to upload"}</p>
          <input
            ref={inputRef}
            type="file"
            className="hidden"
            onChange={(e) => e.target.files?.[0] && handleFile(e.target.files[0])}
          />
        </div>
        {error && <p className="mt-3 text-xs text-rose-600 bg-rose-50 border border-rose-200 rounded-lg p-2 font-mono">{error}</p>}

        {files.length > 0 && (
          <div className="mt-4 space-y-2">
            {files.map((f) => (
              <div key={f} className="flex items-center justify-between px-3 py-2 rounded-lg bg-white border border-slate-200 text-xs font-mono">
                <span className="flex items-center gap-2 font-medium text-slate-800 truncate"><FileText size={14} className="shrink-0 text-blue-600" />{f}</span>
                <button
                  onClick={() => api.deleteDataset(info.key, f).then(onChanged).catch((e: any) => setError(e.message || "Delete failed"))}
                  className="p-1 text-slate-400 hover:text-rose-600 rounded transition-colors cursor-pointer shrink-0"
                >
                  <Trash2 size={12} />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="mt-5 pt-3.5 border-t border-slate-100">
        <p className="text-[10px] font-mono font-semibold uppercase tracking-wider text-slate-400 mb-2">Recommended open-source sources</p>
        <div className="space-y-1.5">
          {info.sources.map((s) => (
            <a
              key={s.name}
              href={s.url}
              target="_blank"
              rel="noreferrer"
              className="flex items-center justify-between text-[11px] font-medium text-slate-700 hover:text-blue-600 transition-colors group"
            >
              <span className="truncate">{s.name} — <span className="text-slate-400 font-mono text-[10px]">{s.note}</span></span>
              <ExternalLink size={11} className="shrink-0 opacity-0 group-hover:opacity-100 transition-opacity" />
            </a>
          ))}
        </div>
      </div>
    </div>
  );
}
