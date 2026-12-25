// The three faces of the case screen (start, new case, open case) and the box that adds evidence.
import { useContext, type ReactNode } from "react";
import { pick } from "../api";
import type { Tab } from "../App";
import { CaseDetails } from "../CaseDetails";
import { Computers } from "../context";
import { IMAGES, KINDS, lastName, type InputKind } from "./common";

type StartProps = {
  busy: boolean;
  folder: string;
  openFolder: string;
  /** The folder of the open case, without the computer in it. */
  caseRoot: string;
  /** The last case that opened. */
  existing: string;
  openExisting: (path: string, next?: Tab) => void;
  onNew: () => void;
  onSettings: () => void;
  onError: (s: string) => void;
};

export function StartScreen({ busy, folder, openFolder, caseRoot, existing, openExisting, onNew, onSettings, onError }: StartProps) {
  const browseCase = () => pick({ directory: true, defaultPath: existing || folder || undefined })
    .then((p) => (typeof p === "string" ? openExisting(p, "Case") : undefined), (e) => onError(String(e)));

  return (
    <div className="cs-start">
      <button className="cs-choice" disabled={busy} onClick={browseCase}>
        <strong>Open a case</strong>
        <span>Choose the folder of a case made before</span>
      </button>
      <button className="cs-choice" disabled={busy} onClick={onNew}>
        <strong>New case</strong>
        <span>Add evidence: a disk, memory, a capture</span>
      </button>
      <div className="cs-recent">
        <div><button className="cs-link" onClick={onSettings}>Settings and API keys</button></div>
        {openFolder
          ? <button className="cs-link" disabled={busy} onClick={() => openExisting(openFolder, "Case")}>← Back to {lastName(caseRoot)}</button>
          : existing && (
            <button className="cs-link" disabled={busy} title={existing} onClick={() => openExisting(existing, "Case")}>
              Open the last case: {lastName(existing.replace(/[\\/]computers[\\/][^\\/]+$/i, ""))}
            </button>
          )}
      </div>
    </div>
  );
}

type NewProps = {
  busy: boolean;
  folder: string;
  changeFolder: (s: string) => void;
  /** The folder already holds a case. */
  held: boolean;
  onBack: () => void;
  /** The box that adds evidence. */
  children: ReactNode;
};

export function NewCase({ busy, folder, changeFolder, held, onBack, children }: NewProps) {
  return (
    <>
      <div className="cs-head">
        <button disabled={busy} onClick={onBack}>← Back</button>
        <h2>New case</h2>
      </div>
      <label>
        Case folder
        <div className="row">
          <input value={folder} disabled={busy} onChange={(e) => changeFolder(e.target.value)} />
          <button disabled={busy} onClick={() => pick({ directory: true, defaultPath: folder || undefined }).then((p) => typeof p === "string" && changeFolder(p))}>Browse…</button>
        </div>
        {held && <p className="note">This folder already holds a case: what you read is added to it.</p>}
      </label>
      {children}
    </>
  );
}

/** The "Add computer" form, while it is filled in. */
export type NewComputer = { name: string; evidence: string };

type OpenProps = {
  busy: boolean;
  openFolder: string;
  caseRoot: string;
  evidence: string;
  newOne?: NewComputer;
  setNewOne: (next: NewComputer | undefined | ((form: NewComputer | undefined) => NewComputer | undefined)) => void;
  addComputer: (form: NewComputer) => void;
  openExisting: (path: string, next?: Tab) => void;
  onAnother: () => void;
  /** How many runs are going on. */
  running: number;
  onRebuild: () => void;
  onError: (s: string) => void;
  /** The box that adds evidence. */
  children: ReactNode;
};

export function OpenCase({ busy, openFolder, caseRoot, evidence, newOne, setNewOne, addComputer, openExisting, onAnother, running, onRebuild, onError, children }: OpenProps) {
  const computers = useContext(Computers);
  const browseNew = async (directory: boolean) => {
    const path = await pick({ directory, defaultPath: newOne?.evidence || evidence || undefined, filters: directory ? undefined : [{ name: "Image", extensions: IMAGES }] });
    if (typeof path === "string") setNewOne((form) => form && { ...form, evidence: path });
  };

  return (
    <>
      <div className="cs-head">
        <h2 title={openFolder}>{lastName(caseRoot)}</h2>
        <span className="cs-spacer" />
        <button disabled={busy} onClick={onAnother}>Another case</button>
      </div>
      <div className="row cs-computers">
        {computers.list.length > 1 && computers.list.map((c) => (
          <button key={c.folder} className={c.current ? "selected" : undefined} disabled={busy} title={c.error ?? c.folder}
            onClick={() => !c.current && openExisting(c.folder, "Case")}>{c.name}</button>
        ))}
        <button disabled={busy} aria-expanded={!!newOne} onClick={() => setNewOne(newOne ? undefined : { name: "", evidence: "" })}>
          + Add computer
        </button>
      </div>
      {newOne && (
        <form className="cs-card" onSubmit={(e) => { e.preventDefault(); if (!busy && (newOne.name.trim() || newOne.evidence)) addComputer(newOne); }}>
          <label>
            Its evidence (image or triage folder)
            <div className="row">
              <input value={newOne.evidence} disabled={busy} onChange={(e) => setNewOne({ ...newOne, evidence: e.target.value })} />
              <button type="button" disabled={busy} onClick={() => browseNew(false)}>Image…</button>
              <button type="button" disabled={busy} onClick={() => browseNew(true)}>Folder…</button>
            </div>
          </label>
          <label>
            Name (optional)
            <input value={newOne.name} disabled={busy} maxLength={60} placeholder="Else taken from the evidence"
              onChange={(e) => setNewOne({ ...newOne, name: e.target.value })} />
          </label>
          <button className="primary" disabled={busy || !(newOne.name.trim() || newOne.evidence)}>Add and scan</button>
        </form>
      )}
      <CaseDetails key={openFolder} busy={busy} running={running} onError={onError} onRebuild={onRebuild} />
      <h3>Read evidence into this case</h3>
      {children}
    </>
  );
}

type IntakeProps = {
  /** Evidence as one folder, read together, or one thing at a time. */
  how: "folder" | "single";
  setHow: (how: "folder" | "single") => void;
  kind: InputKind;
  onKind: (kind: InputKind) => void;
  wholeFolder: ReactNode;
  single: Record<InputKind, ReactNode>;
};

export function Intake({ how, setHow, kind, onKind, wholeFolder, single }: IntakeProps) {
  return (
    <div className="cs-card">
      <div className="cs-switch" role="group" aria-label="How to add evidence">
        <button className={how === "folder" ? "selected" : undefined} aria-pressed={how === "folder"} onClick={() => setHow("folder")}>
          A whole folder
        </button>
        <button className={how === "single" ? "selected" : undefined} aria-pressed={how === "single"} onClick={() => setHow("single")}>
          One by one
        </button>
      </div>
      {how === "folder" ? wholeFolder : (
        <>
          <div className="cs-tabs" role="group" aria-label="What to add">
            {KINDS.map(([id, title]) => (
              <button key={id} className={kind === id ? "selected" : undefined} aria-pressed={kind === id}
                onClick={() => onKind(id)}>{title}</button>
            ))}
          </div>
          {single[kind]}
        </>
      )}
    </div>
  );
}
