// The boxes of ticks: disk tools, online checks and memory plugins.
import type { ReactNode } from "react";
import type { Found, MemoryPlugin } from "../api";
import { KeysButton } from "../Reputation";

// Plugins of this group take secrets out of the image, so they are only ever ticked by hand.
export const SECRETS = "Passwords";

// What each tool reads, said in words; its own name follows in small type.
const WHAT: Record<string, string> = {
  amcacheparser: "Programs seen (Amcache)",
  appcompatcacheparser: "Programs run (Shimcache)",
  content: "Text inside files, for search",
  databases: "Rows inside databases, for search",
  evtxecmd: "Windows event logs",
  hashes: "Signatures and known hashes",
  hidden: "Hidden and disguised files",
  jlecmd: "Jump lists (recent files)",
  lecmd: "Shortcut (LNK) files",
  mftecmd: "File table ($MFT)",
  mftecmd_usn: "File changes (USN journal)",
  ntds: "Domain accounts and hashes (NTDS.dit)",
  outlook: "Outlook mail",
  pecmd: "Prefetch (programs run)",
  rbcmd: "Recycle Bin",
  recentfilecacheparser: "Recent programs (Windows 7)",
  recmd: "Registry",
  recmd_unlogged: "Registry without its logs",
  resident: "Small and deleted files",
  sam: "Local accounts and secrets (SAM)",
  sbecmd: "Folders opened (ShellBags)",
  skype: "Skype chats",
  sqlecmd: "Browser and app databases",
  srumecmd: "Program and network use (SRUM)",
  sumecmd: "Server user access logs",
  webcache: "Internet Explorer and Edge history",
  wxtcmd: "Windows timeline (activities)",
};

/** A titled box of choices. */
export function Group({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  return (
    <div className="cs-group">
      <div className="cs-group-head">
        <strong>{title}</strong>
        {hint && <span className="note">{hint}</span>}
      </div>
      {children}
    </div>
  );
}

/** One box for a whole list: ticked when everything in it is, half-ticked when only some is. */
export function ChooseAll({ ids, have, set, busy, extra }: { ids: string[]; have: Set<string>; set: (s: Set<string>) => void; busy: boolean; extra?: string }) {
  const count = ids.filter((id) => have.has(id)).length;
  return (
    <label className="check">
      <input
        type="checkbox"
        disabled={busy || !ids.length}
        checked={ids.length > 0 && count === ids.length}
        ref={(box) => { if (box) box.indeterminate = count > 0 && count < ids.length; }}
        onChange={(e) => set(e.target.checked ? new Set([...have, ...ids]) : new Set())}
      />
      Choose all{extra}
    </label>
  );
}

const toggle = (have: Set<string>, id: string, on: boolean) => {
  const next = new Set(have);
  if (on) next.add(id);
  else next.delete(id);
  return next;
};

type ToolProps = {
  list: Found[];
  have: Set<string>;
  set: (s: Set<string>) => void;
  /** The tools were counted against a disk: show the counts, and grey out those with nothing. */
  counted: boolean;
  busy: boolean;
};

export function ToolChecks({ list, have, set, counted, busy }: ToolProps) {
  return (
    <div className="cs-checks">
      {list.map((f) => (
        <label key={f.id} className="check">
          <input type="checkbox" disabled={busy || (counted && !f.count)} checked={have.has(f.id)}
            onChange={(e) => set(toggle(have, f.id, e.target.checked))} />
          <span>
            {WHAT[f.id] ?? f.name}
            <small>{[WHAT[f.id] && f.name, counted && `${f.count.toLocaleString()} ${f.count === 1 ? "file" : "files"}`].filter(Boolean).join(" · ")}</small>
          </span>
        </label>
      ))}
    </div>
  );
}

export function OnlineChecks({ allOffline, ...tools }: ToolProps & { allOffline: boolean }) {
  return tools.list.length > 0 && (
    <Group title="Online checks" hint={allOffline ? "offline mode is on (Settings): these will not run" : "these send file hashes out; off unless ticked"}>
      <ToolChecks {...tools} />
      <div><KeysButton /></div>
    </Group>
  );
}

export function PluginChecks({ list, wanted, setWanted, busy }: { list: MemoryPlugin[]; wanted: Set<string>; setWanted: (s: Set<string>) => void; busy: boolean }) {
  return (
    <div className="checks">
      {list.map((p) => (
        <label key={p.id} className="check">
          <input
            type="checkbox"
            disabled={busy || p.id === "info"}
            checked={p.id === "info" || wanted.has(p.id)}
            onChange={(e) => {
              const next = new Set(wanted);
              if (e.target.checked) next.add(p.id);
              else next.delete(p.id);
              setWanted(next);
            }}
          />
          {p.name}
        </label>
      ))}
    </div>
  );
}
