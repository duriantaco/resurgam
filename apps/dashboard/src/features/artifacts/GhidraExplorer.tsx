import { useState } from "react";
import { GhidraFunctions } from "./GhidraFunctions";
import { GhidraReferencePanel } from "./GhidraReferencePanel";

type ExplorerTab = "functions" | "imports" | "strings" | "callgraph";

const TABS: readonly { readonly id: ExplorerTab; readonly label: string }[] = [
  { id: "functions", label: "Functions" },
  { id: "imports", label: "Imports" },
  { id: "strings", label: "Strings" },
  { id: "callgraph", label: "Call graph" },
];

export function GhidraExplorer({ analysisId }: { readonly analysisId: string }) {
  const [open, setOpen] = useState(false);
  return (
    <section className="ghidra-explorer" aria-label="Verified Ghidra documents">
      <div className="ghidra-explorer__launch">
        <div>
          <strong>Semantic reverse-engineering documents</strong>
          <p>
            Browse the verified publication by semantic identifier. No analyser path or arbitrary
            file is exposed.
          </p>
        </div>
        <button
          className="button button--secondary"
          type="button"
          aria-expanded={open}
          onClick={() => setOpen((value) => !value)}
        >
          {open ? "Close explorer" : "Open explorer"}
        </button>
      </div>
      {open ? <GhidraWorkspace analysisId={analysisId} /> : null}
    </section>
  );
}

function GhidraWorkspace({ analysisId }: { readonly analysisId: string }) {
  const [tab, setTab] = useState<ExplorerTab>("functions");
  return (
    <div className="ghidra-workspace">
      <nav className="tab-list" aria-label="Ghidra document families">
        {TABS.map((item) => (
          <button
            key={item.id}
            className={tab === item.id ? "tab-button is-active" : "tab-button"}
            type="button"
            aria-pressed={tab === item.id}
            onClick={() => setTab(item.id)}
          >
            {item.label}
          </button>
        ))}
      </nav>
      {tab === "functions" ? (
        <GhidraFunctions analysisId={analysisId} />
      ) : (
        <GhidraReferencePanel key={tab} analysisId={analysisId} kind={tab} />
      )}
    </div>
  );
}
