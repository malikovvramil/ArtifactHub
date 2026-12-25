// What the table writes to disk (CSV export, samples, memory dumps) and the line saying what came of it.
import { useState } from "react";
import { api, type DumpKind, type Filter } from "../api";

export type Message = { text: string; files?: string[] };

export function useFileActions(onError: (s: string) => void) {
  // What the last export, sample or dump said, with the files a dump made.
  const [message, setMessage] = useState<Message>();
  const [exporting, setExporting] = useState(false);

  const dump = (kind: DumpKind, value: string) => {
    setMessage({ text: "Dumping from the memory image…" });
    api.memoryDump(kind, value).then(
      (files) => setMessage({ text: `${files.length} file${files.length === 1 ? "" : "s"} dumped and added to Samples.`, files }),
      (e) => {
        setMessage(undefined);
        onError(String(e));
      },
    );
  };

  const keepSample = (path: string) => {
    api.sampleAdd(path).then(
      () => setMessage({ text: `Added to Samples: ${path}` }),
      (e) => onError(String(e)),
    );
  };

  /** `hidden` is how many known-good rows the export leaves out. */
  const exportAll = (source: string, filter: Filter, hidden?: number) => {
    setMessage({ text: "Exporting…" });
    setExporting(true);
    api.export(source, filter).then(
      ([path, rows]) => {
        const left = hidden ? `; ${hidden.toLocaleString()} known-good rows left out` : "";
        setMessage({ text: `${rows.toLocaleString()} rows saved to ${path}${left}` });
      },
      (e) => {
        setMessage(undefined);
        onError(String(e));
      },
    ).finally(() => setExporting(false));
  };

  return { message, setMessage, exporting, dump, keepSample, exportAll };
}
