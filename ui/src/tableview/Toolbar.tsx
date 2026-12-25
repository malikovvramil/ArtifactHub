// The lines above the table: filter bar, View and Export menus, and notes about what is shown.
import type { ReactNode } from "react";
import type { Filter, Page, Rule } from "../api";
import type { useTime } from "../time";
import { FilterBar } from "../FilterBar";
import { setKnown, type Known } from "../known";
import { MenuButton, type MenuEntry } from "../Menu";
import { PasswordCheck } from "../Passwords";
import type { Message } from "./useFileActions";

const comparesTime = (r: Rule): boolean =>
  "items" in r ? r.items.some(comparesTime) : ["before", "after", "between"].includes(r.op);

type Props = {
  source: string;
  data: Page | null;
  filter: Filter;
  change: (f: Filter) => void;
  combined: boolean;
  judged: boolean;
  /** A table of password hashes. */
  hashes: boolean;
  time: ReturnType<typeof useTime>;
  known: Known;
  closePanels: () => void;
  choosing: boolean;
  setChoosing: (choosing: boolean) => void;
  hideEmpty: boolean;
  keepEmpty: (on: boolean) => void;
  /** The known list as it is being edited, while its panel is open. */
  listed?: string;
  setListed: (listed: string | undefined) => void;
  online?: { file?: string };
  setOnline: (online: { file?: string } | undefined) => void;
  total: number;
  exporting: boolean;
  exportAll: () => void;
  message?: Message;
  dismiss: () => void;
  openFile: (path: string) => void;
  toolbar?: ReactNode;
  viewItems: MenuEntry[];
  exportItems: MenuEntry[];
  onViewClick?: () => void;
  notice?: ReactNode;
};

export function Toolbar({
  source, data, filter, change, combined, judged, hashes, time, known, closePanels, choosing, setChoosing, hideEmpty, keepEmpty,
  listed, setListed, online, setOnline, total, exporting, exportAll, message, dismiss, openFile, toolbar, viewItems, exportItems, onViewClick, notice,
}: Props) {
  const viewMenu: MenuEntry[] = [
    { label: "Columns…", checked: choosing, run: () => { closePanels(); setChoosing(!choosing); } },
    source !== "events" && !combined && { label: "Hide empty columns", checked: hideEmpty, keepOpen: true, run: () => keepEmpty(!hideEmpty) },
    ...viewItems,
    judged && {
      label: source.startsWith("pcap_") ? "Hide noise" : "Hide known-good",
      checked: known.on,
      keepOpen: true,
      title: source.startsWith("pcap_")
        ? "Leaves out device discovery, vendors' update and certificate traffic, and the domains and addresses you listed. Rows that memory, the logs, a file or a password point to stay. Nothing is deleted."
        : "Leaves out Windows' own component folders, everyday network traffic and what you listed. Nothing is deleted.",
      run: () => setKnown({ ...known, on: !known.on }),
    },
    judged && {
      label: "Known list…",
      checked: listed !== undefined,
      run: () => { closePanels(); setListed(listed === undefined ? known.rules.join("\n") : undefined); },
    },
  ];

  return (
    <div className="toolbar">
      <FilterBar source={source} columns={data?.columns ?? []} filter={filter} onChange={change}>
        <span style={{ display: "contents" }} onClickCapture={onViewClick}>
          <MenuButton label="View ▾" title="Columns and what the table leaves out" items={viewMenu} />
        </span>
        <MenuButton label="Export ▾" title="Save rows to a file" items={[
          { label: "Export CSV", title: "Every row that matches the filter", disabled: !total || exporting, run: exportAll },
          ...exportItems,
        ]} />
        {/^(files|file_hashes|online_hashes|virustotal|mhr_hashes|bazaar_hashes)$/.test(source) && (
          <button aria-expanded={!!online} title="VirusTotal, MalwareBazaar and Team Cymru; only file hashes are sent"
            onClick={() => { closePanels(); setOnline(online ? undefined : {}); }}>Online checks</button>
        )}
        {toolbar}
      </FilterBar>
      {notice}
      {!!data?.left_out.length && (
        <p className="error full" role="alert">Rows are missing. Not read: {data.left_out.join("; ")}</p>
      )}
      {hashes && <PasswordCheck />}
      {(filter.from || filter.to) && data && (
        <p className="note full">
          {data.time_columns.length ? `Time range checks: ${data.time_columns.join(", ")} (UTC unless a column says local)` : "This table has no time column."}
          {!time.utc && data.time_columns.length > 0 && ` Enter From and To in UTC, not in ${time.zone}.`}
        </p>
      )}
      {!time.utc && !filter.from && !filter.to && comparesTime(filter.rule) && (
        <p className="note full">Times typed in conditions are UTC, not {time.zone}.</p>
      )}
      {known.on && data && data.hidden > 0 && (
        <p className="note full" role="status">
          {data.hidden.toLocaleString()} matching rows are hidden as {source.startsWith("pcap_") ? "noise" : "known-good"}. Nothing is deleted ·{" "}
          <button type="button" className="name-link" onClick={() => setKnown({ ...known, on: false })}>show</button>
        </p>
      )}
      {message && (
        <div className="note full message" role="status">
          <span>{message.text}</span>
          {message.files?.slice(0, 6).map((file) => (
            <button key={file} title={file} onClick={() => openFile(file)}>Open {file.split("/").pop()}</button>
          ))}
          <button aria-label="Dismiss message" title="Dismiss" onClick={dismiss}>×</button>
        </div>
      )}
    </div>
  );
}
