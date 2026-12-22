import { useEffect, useState } from "react";
import { api, type Condition, type Filter, type Page } from "./api";
import { EMPTY } from "./FilterBar";

/** One ready-made answer: a table, the columns that matter and an optional filter. */
type Card = { title: string; source: string; columns: string[]; where?: Condition[]; sort?: string };
type Question = { title: string; note: string; cards: Card[] };

const is = (column: string, op: string, value = ""): Condition => ({ column, op, value });

const QUESTIONS: Question[] = [
  {
    title: "System",
    note: "From the registry. Registry times are UTC.",
    cards: [{
      title: "Computer", source: "recmd_registry", columns: ["ValueName", "ValueData"],
      where: [
        is("Category", "is", "System Info"),
        is("ValueName", "is one of",
          "ComputerName|ProductName|EditionID|CurrentBuildNumber|RegisteredOwner|InstallDate|TimeZoneKeyName|ShutdownTime|DhcpIPAddress|LastLoggedOnUser|LastUsedUsername"),
      ],
    }],
  },
  {
    title: "Users and logons",
    note: "Accounts from SAM. A login count covers local sign-ins only.",
    cards: [{
      title: "Accounts", source: "recmd_registry_useraccounts", sort: "LastLoginTime",
      columns: ["UserName", "UserId", "TotalLoginCount", "LastLoginTime", "CreatedOn", "PasswordHint", "Groups"],
    }],
  },
  {
    title: "Programs run",
    note: "UserAssist is per user and covers programs started from the desktop. Prefetch shows that an executable ran, not who ran it.",
    cards: [
      { title: "UserAssist", source: "recmd_registry_userassist", sort: "LastExecuted",
        columns: ["ProgramName", "RunCounter", "LastExecuted", "BatchKeyPath"], where: [is("LastExecuted", "is not empty")] },
      { title: "Prefetch", source: "pecmd_prefetch", sort: "LastRun", columns: ["ExecutableName", "RunCount", "LastRun"] },
    ],
  },
  {
    title: "Files opened and deleted",
    note: "Recent documents and the Recycle Bin. An entry proves the name was recorded, not what the file contained.",
    cards: [
      { title: "Recent documents", source: "recmd_registry_recentdocs", sort: "OpenedOn", columns: ["TargetName", "OpenedOn", "Extension"] },
      { title: "Deleted to Recycle Bin", source: "rbcmd_recyclebin", sort: "DeletedOn", columns: ["FileName", "FileSize", "DeletedOn", "SourceName"] },
    ],
  },
  {
    title: "Web",
    note: "Browser databases. A visit can also come from a redirect.",
    cards: [
      { title: "Chrome and Edge history", source: "sqlecmd_chromiumbrowser_historyvisits", sort: "VisitTime (UTC)", columns: ["VisitTime (UTC)", "URLTitle", "URL"] },
      { title: "Firefox history", source: "sqlecmd_firefox_history", sort: "LastVisitDate", columns: ["LastVisitDate", "Title", "URL"] },
      { title: "Searches", source: "sqlecmd_chromiumbrowser_keywordsearches", sort: "LastVisitTime", columns: ["LastVisitTime", "KeywordSearchTerm"] },
      { title: "Downloads", source: "sqlecmd_chromiumbrowser_downloads", sort: "StartTime", columns: ["StartTime", "TargetPath", "TabURL"] },
      { title: "Typed in Internet Explorer", source: "recmd_registry_typedurls", columns: ["Url", "Timestamp"] },
    ],
  },
  {
    title: "USB and networks",
    note: "Times named LOCAL are in the computer's time zone.",
    cards: [
      { title: "USB devices", source: "recmd_registry_usb", columns: ["DeviceDesc", "FriendlyName", "SerialNumber", "FirstInstalled", "LastConnected"] },
      { title: "Known networks", source: "recmd_registry_knownnetworks", columns: ["NetworkName", "FirstConnectLOCAL", "LastConnectedLOCAL", "GatewayMacAddress"] },
    ],
  },
  {
    title: "Starts automatically",
    note: "Places that run without the user. Being listed here is normal for most software.",
    cards: [
      { title: "Run keys and other autoruns", source: "recmd_registry", columns: ["Description", "ValueName", "ValueData"], where: [is("Category", "is", "Autoruns"), is("Description", "does not contain", "TaskCache")] },
      { title: "Scheduled tasks with a command", source: "recmd_registry_taskcache", sort: "LastStart", columns: ["Path", "Command", "Arguments", "LastStart"], where: [is("Command", "is not empty")] },
      { title: "Services outside System32", source: "recmd_registry_services", columns: ["Name", "ImagePath", "StartMode"], where: [is("ImagePath", "is not empty"), is("ImagePath", "does not contain", "system32")] },
    ],
  },
  {
    title: "Installed programs",
    note: "From the Uninstall keys. Portable programs do not appear here.",
    cards: [{ title: "Programs", source: "recmd_registry_uninstall", sort: "InstallDate", columns: ["DisplayName", "DisplayVersion", "Publisher", "InstallDate"] }],
  },
];

const ROWS = 12;
const filterOf = (card: Card): Filter => ({
  ...EMPTY,
  rule: { any: false, items: card.where ?? [] },
  sort: card.sort ?? "",
  descending: true,
});

type OpenFn = (source: string, filter: Filter) => void;

function CardView({ card, onOpen }: { card: Card; onOpen: OpenFn }) {
  const [data, setData] = useState<Page>();
  const [error, setError] = useState("");
  useEffect(() => {
    api.page(card.source, filterOf(card), 0, 200).then(setData, (e) => setError(String(e)));
  }, []);

  if (error) return <p className="error">{card.title}: {error}</p>;
  if (!data) return <p role="status">{card.title}: loading…</p>;
  const at = card.columns.filter((c) => data.columns.includes(c)).map((c) => [c, data.columns.indexOf(c)] as const);
  // The registry often records the same value in several keys.
  const unique = [...new Map(data.rows.map((r) => [at.map(([, i]) => r[i]).join("\u0000"), r])).values()];

  return (
    <div>
      <div className="row">
        <h3>{card.title}</h3>
        <button onClick={() => onOpen(card.source, filterOf(card))}>Open all {data.total.toLocaleString()}</button>
      </div>
      {unique.length === 0 ? <p className="note">Nothing found.</p> : (
        <table>
          <thead><tr>{at.map(([c]) => <th key={c}>{c}</th>)}</tr></thead>
          <tbody>
            {unique.slice(0, ROWS).map((row, r) => (
              <tr key={r}>{at.map(([c, i]) => <td key={c} title={row[i] ?? ""}>{row[i]}</td>)}</tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function Overview({ onOpen, onError }: { onOpen: OpenFn; onError: (s: string) => void }) {
  const [tables, setTables] = useState<Set<string>>();
  const [chosen, setChosen] = useState(0);
  useEffect(() => {
    api.tables().then((list) => setTables(new Set(list.map(([t]) => t))), (e) => onError(String(e)));
  }, []);

  const question = QUESTIONS[chosen];
  const cards = question.cards.filter((c) => tables?.has(c.source));
  return (
    <section className="split">
      <nav className="list">
        {QUESTIONS.map((q, i) => (
          <button key={q.title} className={i === chosen ? "selected" : undefined} onClick={() => setChosen(i)}>{q.title}</button>
        ))}
      </nav>
      <div className="page answers">
        <p className="note">{question.note}</p>
        {tables && cards.length === 0 && <p>No data for this. Run the parsers on the Case screen, or the evidence has no such artifact.</p>}
        {cards.map((c) => <CardView key={c.title} card={c} onOpen={onOpen} />)}
      </div>
    </section>
  );
}
