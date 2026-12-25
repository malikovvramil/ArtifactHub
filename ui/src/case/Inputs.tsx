// Evidence added one thing at a time: a panel for each kind.
import type { Dispatch, SetStateAction } from "react";
import { api, pick, type Found } from "../api";
import type { Tab } from "../App";
import { ChooseAll, Group, OnlineChecks, PluginChecks, SECRETS, ToolChecks } from "./Choices";
import { IMAGES, type CaseRun } from "./common";
import type { MemoryChoice } from "./hooks";

const chooseFile = async (current: string, set: (s: string) => void, name: string, extensions: string[]) => {
  const path = await pick({ defaultPath: current || undefined, filters: [{ name, extensions }, { name: "All files", extensions: ["*"] }] });
  if (typeof path === "string") set(path);
};

type DiskProps = {
  run: CaseRun;
  evidence: string;
  setEvidence: (s: string) => void;
  found: Found[];
  setFound: (found: Found[]) => void;
  chosen: Set<string>;
  setChosen: Dispatch<SetStateAction<Set<string>>>;
  /** Tools with nothing on this disk are listed too. */
  all: boolean;
  setAll: (all: boolean) => void;
  /** Runs of this computer are going on. */
  waiting: boolean;
  reading: boolean;
  allOffline: boolean;
  onStarted: (id: number) => void;
};

export function DiskInput({ run, evidence, setEvidence, found, setFound, chosen, setChosen, all, setAll, waiting, reading, allOffline, onStarted }: DiskProps) {
  const { folder, busy, work, stopped, openCase, setLog } = run;
  const local = found.filter((f) => !f.optional);
  const present = local.filter((f) => f.count > 0);
  const absent = local.length - present.length;
  const online = found.filter((f) => f.optional);
  const sending = online.filter((f) => chosen.has(f.id)).length;

  const scan = () =>
    work(async () => {
      await openCase(folder, true);
      if (stopped.current) return;
      const inventory = await api.scan(evidence);
      setFound(inventory);
      // An online check the examiner ticked stays ticked when the evidence is scanned again.
      setChosen((before) => new Set(inventory.filter((f) => f.count > 0 && (!f.optional || before.has(f.id))).map((f) => f.id)));
    }, true);

  const start = () =>
    work(async () => {
      setLog([]);
      await openCase(folder, true);
      onStarted(await api.run(evidence, [...chosen]));
    });

  const browse = async (directory: boolean) => {
    const path = await pick({ directory, defaultPath: evidence || undefined, filters: directory ? undefined : [{ name: "Image", extensions: IMAGES }] });
    if (typeof path === "string") setEvidence(path);
  };

  return (
    <>
      <label>
        Disk image or triage folder (AD1, E01, VHDX, raw)
        <div className="row">
          <input value={evidence} disabled={busy} onChange={(e) => setEvidence(e.target.value)} />
          {/* Blue marks the next step: choosing the evidence, then Scan, then Run. */}
          <button className={evidence ? undefined : "primary"} disabled={busy} onClick={() => browse(false)}>Image…</button>
          <button className={evidence ? undefined : "primary"} disabled={busy} onClick={() => browse(true)}>Folder…</button>
          <button className={evidence && !found.length ? "primary" : undefined} disabled={busy || !folder || !evidence || waiting}
            title={waiting ? "Waits until the runs of this computer have ended" : undefined} onClick={scan}>Scan</button>
        </div>
      </label>
      {found.length === 0 && <p className="note">Scan lists what the disk holds. Then tick the tools to run.</p>}
      {found.length > 0 && (
        <>
          <Group title="Tools" hint={`${chosen.size - sending} of ${present.length} ticked`}>
            <ChooseAll ids={present.map((f) => f.id)} have={chosen} set={setChosen} busy={busy} />
            <ToolChecks list={all ? local : present} have={chosen} set={setChosen} counted busy={busy} />
            {absent > 0 && (
              <button className="cs-link" onClick={() => setAll(!all)}>
                {all ? "Hide" : "Show"} the {absent} with nothing on this disk
              </button>
            )}
          </Group>
          <OnlineChecks list={online} have={chosen} set={setChosen} counted busy={busy} allOffline={allOffline} />
          <div className="row cs-run">
            <button className="primary" disabled={busy || chosen.size === 0 || reading} onClick={start}>
              {busy ? "Working…" : reading ? "Running…" : "Run selected tools"}
            </button>
            {sending > 0 && <span className="note">{sending} online: file hashes will be sent out</span>}
          </div>
        </>
      )}
    </>
  );
}

type MemoryProps = {
  run: CaseRun;
  image: string;
  setImage: (s: string) => void;
  pagefile: string;
  setPagefile: (s: string) => void;
  memory: MemoryChoice;
  allOffline: boolean;
  reading: boolean;
  onStarted: (id: number) => void;
};

export function MemoryInput({ run, image, setImage, pagefile, setPagefile, memory, allOffline, reading, onStarted }: MemoryProps) {
  const { folder, busy, work, stopped, openCase, setLog } = run;
  const { plugins, wanted, setWanted, offline, keepOffline } = memory;
  const secrets = plugins.some((p) => p.group === SECRETS);

  const analyse = () =>
    work(async () => {
      setLog([]);
      await openCase(folder, true);
      if (stopped.current) return;
      onStarted(await api.memoryRun(image, pagefile, [...wanted], offline));
    });

  return (
    <>
      <label>
        Memory image
        <div className="row">
          <input value={image} disabled={busy} onChange={(e) => setImage(e.target.value)} />
          <button className={image ? undefined : "primary"} disabled={busy}
            onClick={() => chooseFile(image, setImage, "Memory image", ["mem", "raw", "vmem", "dmp", "lime", "bin"])}>Image…</button>
        </div>
      </label>
      <label>
        Pagefile (optional)
        <div className="row">
          <input value={pagefile} disabled={busy} onChange={(e) => setPagefile(e.target.value)} />
          <button disabled={busy} onClick={() => chooseFile(pagefile, setPagefile, "Pagefile", ["sys"])}>File…</button>
        </div>
      </label>
      <Group title="Plugins" hint={`${wanted.size} ticked`}>
        <ChooseAll ids={plugins.filter((p) => p.id !== "info" && p.group !== SECRETS).map((p) => p.id)} have={wanted} set={setWanted} busy={busy}
          extra={secrets ? " plugins (password hashes, LSA secrets and cached domain logons are ticked separately)" : " plugins"} />
        <PluginChecks list={plugins.filter((p) => p.quick)} wanted={wanted} setWanted={setWanted} busy={busy} />
        <details>
          <summary>More plugins ({plugins.filter((p) => !p.quick).length})</summary>
          {[...new Set(plugins.filter((p) => !p.quick).map((p) => p.group))].map((group) => (
            <div key={group}>
              <strong>{group}</strong>
              <PluginChecks list={plugins.filter((p) => !p.quick && p.group === group)} wanted={wanted} setWanted={setWanted} busy={busy} />
            </div>
          ))}
        </details>
        <label className="check" title="Without this, Windows symbol files are fetched from Microsoft the first time. Only their name and ID are sent.">
          <input type="checkbox" checked={offline || allOffline} disabled={busy || allOffline} onChange={(e) => keepOffline(e.target.checked)} />
          Offline: do not download Windows symbols
        </label>
      </Group>
      <div className="row cs-run">
        <button className="primary" disabled={busy || !folder || !image || reading} onClick={analyse}>
          {busy ? "Working…" : reading ? "Running…" : "Analyse memory"}
        </button>
      </div>
    </>
  );
}

type NetworkProps = {
  run: CaseRun;
  capture: string;
  setCapture: (s: string) => void;
  zeek: string;
  setZeek: (s: string) => void;
  reading: boolean;
  onStarted: (id: number) => void;
};

export function NetworkInput({ run, capture, setCapture, zeek, setZeek, reading, onStarted }: NetworkProps) {
  const { folder, busy, work, stopped, openCase, setLog } = run;

  const analyseCapture = () =>
    work(async () => {
      setLog([]);
      await openCase(folder, true);
      if (stopped.current) return;
      onStarted(await api.pcapRun(capture));
      // The case has one set of network tables, so the other source is no longer in it.
      setZeek("");
    });

  const importZeek = () =>
    work(async () => {
      setLog([]);
      await openCase(folder, true);
      if (stopped.current) return;
      onStarted(await api.zeekRun(zeek));
      setCapture("");
    });

  return (
    <>
      <label>
        Network capture (PCAP)
        <div className="row">
          <input value={capture} disabled={busy} onChange={(e) => setCapture(e.target.value)} />
          <button disabled={busy} onClick={() => chooseFile(capture, setCapture, "Packet capture", ["pcap", "pcapng", "cap"])}>File…</button>
          <button className="primary" disabled={busy || !folder || !capture || reading} onClick={analyseCapture}>
            {reading ? "Running…" : "Analyse"}
          </button>
        </div>
      </label>
      <label>
        Zeek (Bro) logs, in place of a capture
        <div className="row">
          <input value={zeek} disabled={busy} onChange={(e) => setZeek(e.target.value)} />
          <button disabled={busy} onClick={() => pick({ directory: true, defaultPath: zeek || undefined }).then((p) => typeof p === "string" && setZeek(p))}>Folder…</button>
          <button className="primary" disabled={busy || !folder || !zeek || reading} onClick={importZeek}>Import</button>
        </div>
      </label>
    </>
  );
}

type OtherProps = {
  run: CaseRun;
  evidence: string;
  setEvidence: (s: string) => void;
  waiting: boolean;
  onOpened: (folder: string, next?: Tab) => void;
};

export function OtherFilesInput({ run, evidence, setEvidence, waiting, onOpened }: OtherProps) {
  const { folder, busy, work, stopped, openCase, setLog, setFailed, onError } = run;

  // Files outside the evidence: a saved web page or a note lying beside the triage folder.
  const addOutside = async (directory: boolean) => {
    const picked = await pick({ directory, multiple: true });
    if (!picked) return;
    const paths = Array.isArray(picked) ? picked : [picked];
    await work(async () => {
      setLog([]);
      const known = await openCase(folder, true);
      if (known && !evidence) setEvidence(known);
      if (stopped.current) return;
      const added = await api.addFiles(paths);
      setFailed(added.problems);
      setLog((l) => [...l, `${added.files} ${added.files === 1 ? "file" : "files"} added: see the Files tab, under case:added/`]);
      onOpened(folder, "Case");
    }, true);
  };

  return (
    <>
      <p className="note">Such as a saved web page or a note. Copied into the case and listed in Files; never run.</p>
      <div className="row">
        <button disabled={busy || !folder || waiting} onClick={() => addOutside(false).catch((e) => onError(String(e)))}>Add file…</button>
        <button disabled={busy || !folder || waiting} onClick={() => addOutside(true).catch((e) => onError(String(e)))}>Add folder…</button>
      </div>
    </>
  );
}
