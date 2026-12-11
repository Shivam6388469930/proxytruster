
"use client";

import { useState } from "react";
import { Search, ShieldCheck, LoaderCircle } from "lucide-react";

interface ScanButtonProps {
  onScan: () => Promise<void>;
}

export default function ScanButton({ onScan }: ScanButtonProps) {
  const [loading, setLoading] = useState(false);

  async function handleScan() {
    if (loading) return;

    setLoading(true);

    try {
      await onScan();
    } catch (error) {
      console.error("Fraud scan failed:", error);
    } finally {
      setLoading(false);
    }
  }

  return (
    <button
      onClick={handleScan}
      disabled={loading}
      className="flex w-full items-center justify-center gap-3
        rounded-xl bg-cyan-500 px-6 py-4 font-semibold
        text-slate-950 transition hover:bg-cyan-400
        disabled:cursor-not-allowed disabled:opacity-50"
    >
      {loading ? (
        <>
          <LoaderCircle className="animate-spin" size={20} />
          Analyzing your device...
        </>
      ) : (
        <>
          <ShieldCheck size={20} />
          Check My Fraud Score
          <Search size={18} />
        </>
      )}
    </button>
  );
}
