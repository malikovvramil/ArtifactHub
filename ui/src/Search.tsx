import { useState } from "react";
import { api } from "./api";

const label = (name: string) => (name === "events" ? "Timeline" : name === "files" ? "Files" : name);

export function Search({ onOpen, onError }: { onOpen: (source: string, text: string) => void; onError: (s: string) => void }) {
  const [text, setText] = useState("");
  const [asked, setAsked] = useState("");
  const [hits, setHits] = useState<[string, number][]>();
  const [busy, setBusy] = useState(false);

  const run = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    onError("");
    try {
      setHits(await api.search(text));
      setAsked(text);
    } catch (error) {
      onError(String(error));
    }
    setBusy(false);
  };

  return (
    <section className="page">
      <form className="row wide" onSubmit={run}>
        <input autoFocus placeholder="File, program, user, URL, IP… (searches every tool)" aria-label="Search everything"
          value={text} onChange={(e) => setText(e.target.value)} />
        <button className="primary" disabled={busy || !text.trim()}>{busy ? "Searching…" : "Search"}</button>
      </form>
      {hits && hits.length === 0 && <p>Nothing contains “{asked}”.</p>}
      {hits && hits.length > 0 && (
        <table>
          <thead><tr><th>Where</th><th>Matching rows</th></tr></thead>
          <tbody>
            {hits.map(([source, count]) => (
              <tr key={source}>
                <td><button onClick={() => onOpen(source, asked)}>{label(source)}</button></td>
                <td>{count.toLocaleString()}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
