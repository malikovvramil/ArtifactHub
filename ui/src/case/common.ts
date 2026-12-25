import type { Dispatch, RefObject, SetStateAction } from "react";

/** Two ways of writing one folder. */
export const sameFolder = (a: string, b: string) => {
  const plain = (path: string) => path.trim().replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
  return plain(a) === plain(b);
};

export const IMAGES = ["ad1", "e01", "vhdx", "dd", "raw", "img", "001"];

export const KINDS = [["disk", "Disk"], ["memory", "Memory (RAM)"], ["network", "Network"], ["files", "Other files"]] as const;
/** What is added when evidence is given one thing at a time. */
export type InputKind = (typeof KINDS)[number][0];

export const lastName = (path: string) => path.replace(/[\\/]+$/, "").split(/[\\/]/).pop() ?? path;

/** What the input panels need to start a run into the case folder in the field. */
export type CaseRun = {
  folder: string;
  busy: boolean;
  work: (task: () => Promise<void>, cancellable?: boolean) => Promise<void>;
  /** Cancel was pressed before the job itself had started. */
  stopped: RefObject<boolean>;
  openCase: (path: string, create?: boolean) => Promise<string>;
  setLog: Dispatch<SetStateAction<string[]>>;
  setFailed: (failed: string[]) => void;
  onError: (s: string) => void;
};
