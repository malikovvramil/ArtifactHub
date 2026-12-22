import { useEffect, useRef, useState } from "react";
import { decodeText, encodeText, encodeTime, formatTicks, parseDate, parseKey, readTimes, xor, type Reading } from "./decode";
import { formatWall, shownTime, useTime, zoneToUtcMs, type Wall } from "./time";
import "./decoder.css";

type Row = Reading & { extra?: string };
type Props = {
  active: boolean;
  /** A "Decode" click elsewhere. */
  request?: { id: number; text: string };
};

/** Works without a case: everything is computed here, nothing is sent anywhere. */
export function Decoder({ active, request }: Props) {
  const box = useRef<HTMLTextAreaElement>(null);
  const [input, setInput] = useState("");
  const [key, setKey] = useState("");
  const [copied, setCopied] = useState("");
  const time = useTime();

  useEffect(() => {
    if (active) box.current?.focus();
  }, [active]);
  useEffect(() => {
    if (!request) return;
    setInput(request.text);
    setCopied("");
  }, [request?.id]);

  // Only the end: leading spaces can be part of what is being encoded.
  const text = input.replace(/[\r\n]+$/, "");

  const date = parseDate(text, time.settings.format === "mdy" ? "mdy" : "dmy");
  let dateRows: Row[] = [];
  let readAs = "";
  if (date) {
    const zone = date.offset === undefined ? time.zone : "UTC";
    const ms = zoneToUtcMs(date.wall, zone) - (date.offset ?? 0) * 60_000;
    const ticks = BigInt(ms) * 10_000n + BigInt(date.fraction);
    const utc = formatTicks(ticks);
    if (utc) {
      readAs = date.offset === undefined ? `Read as ${time.zone} time.` : "Read with the offset written in the text.";
      const here = shownTime(utc, time.settings);
      dateRows = [
        { name: "UTC", value: shownTime(utc, { zone: "UTC", format: time.settings.format }) },
        ...(time.utc ? [] : [{ name: time.zone, value: here }]),
        ...encodeTime(ticks),
      ];
    }
  }

  const times: Row[] = date ? [] : readTimes(text).map((t) => {
    if (t.local) {
      // No zone is stored, so the clock reading is only rewritten in the chosen date format.
      const [y, mo, d, h, mi, s] = t.utc.split(/[- :.]/).map(Number);
      const fraction = t.utc.includes(".") ? t.utc.slice(t.utc.indexOf(".")) : "";
      return { name: t.name, value: formatWall([y, mo, d, h, mi, s] as Wall, time.settings.format, fraction), extra: "local time, as stored" };
    }
    return { name: t.name, value: shownTime(t.utc, time.settings), extra: time.utc ? "UTC" : `${time.zone} · UTC ${t.utc}` };
  });

  const wanted = parseKey(key);
  const groups: [string, Row[], string?][] = [
    ["This date in every format", dateRows, readAs],
    ["As a timestamp", times, "Only years 1971–2100 are listed."],
    ["XOR", wanted === null || !text ? [] : xor(text, wanted)],
    ["Decoded", date ? [] : decodeText(text)],
    ["Encoded", encodeText(text)],
  ];

  const copy = (id: string, value: string) =>
    navigator.clipboard.writeText(value).then(() => setCopied(id), () => setCopied(""));

  return (
    <section className="page decoder">
      <textarea ref={box} rows={4} spellCheck={false} aria-label="Value to decode" value={input}
        placeholder="Paste a number, hex bytes, Base64, URL, SID, GUID or text to decode it. Type a date (2016-06-21 02:24:12 or 21/06/2016 02:24:12) to get every timestamp encoding."
        onChange={(e) => { setInput(e.target.value); setCopied(""); }} />
      <div className="row tools">
        <label className="check">
          XOR key
          <input placeholder="0x5A or 90" value={key} aria-invalid={key.trim() !== "" && wanted === null}
            onChange={(e) => setKey(e.target.value)} />
        </label>
        <button disabled={!input} onClick={() => { setInput(""); box.current?.focus(); }}>Clear</button>
      </div>
      {groups.map(([title, rows, note]) => rows.length > 0 && (
        <div key={title}>
          <h2>{title}</h2>
          {note && <p className="note">{note}</p>}
          <table>
            <tbody>
              {rows.map((r) => {
                const id = `${title} ${r.name}`;
                return (
                  <tr key={r.name}>
                    <th scope="row">{r.name}</th>
                    <td className="value">
                      <div>
                        {r.value}
                        {(r.extra || r.note) && <span className="note">{r.extra ?? r.note}</span>}
                      </div>
                    </td>
                    <td className="act">
                      <button onClick={() => copy(id, r.value)}>{copied === id ? "Copied" : "Copy"}</button>
                      {title === "Decoded" && <button onClick={() => { setInput(r.value); setCopied(""); }}>Use as input</button>}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ))}
    </section>
  );
}
