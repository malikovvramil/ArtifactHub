import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

// What the report says about the case (core/src/case.rs); one for all its computers.
type Details = { name: string; number: string; examiner: string };

const FIELDS = [["name", "Case name"], ["number", "Case number"], ["examiner", "Examiner"]] as const;

export const rebuildTimeline = () => invoke<void>("rebuild_timeline");

type Props = {
  busy: boolean;
  /** Changes when a run starts or ends, so the state of the last load is read again. */
  running: number;
  onRebuild: () => void;
  onError: (s: string) => void;
};

/** The optional case fields, and a warning when the last load never finished. */
export function CaseDetails({ busy, running, onRebuild, onError }: Props) {
  const [saved, setSaved] = useState<Details>();
  const [form, setForm] = useState<Details>();
  const [incomplete, setIncomplete] = useState(false);

  useEffect(() => {
    if (busy) return;
    let current = true;
    invoke<{ details: Details; incomplete: boolean }>("case_details").then((state) => {
      if (!current) return;
      setSaved(state.details);
      // What is being typed is not replaced.
      setForm((typed) => typed ?? state.details);
      setIncomplete(state.incomplete);
    }, (e) => onError(String(e)));
    return () => {
      current = false;
    };
  }, [busy, running]);

  if (!form) return null;
  const changed = FIELDS.some(([id]) => form[id] !== saved?.[id]);
  return (
    <>
      {incomplete && (
        <div className="error" role="alert">
          The last load of this case did not finish (a failed run, or the app was closed during it), so results may be
          missing. Run it again, or <button disabled={busy} onClick={onRebuild}>rebuild the timeline from what is there</button>
        </div>
      )}
      <details>
        <summary>Case details, shown in the report</summary>
        <form className="cs-card" onSubmit={(e) => {
          e.preventDefault();
          invoke("save_case_details", { details: form }).then(() => setSaved(form), (error) => onError(String(error)));
        }}>
          {FIELDS.map(([id, title]) => (
            <label key={id}>
              {title} (optional)
              <input value={form[id]} maxLength={120} onChange={(e) => setForm({ ...form, [id]: e.target.value })} />
            </label>
          ))}
          <button disabled={!changed}>{changed ? "Save" : "Saved"}</button>
        </form>
      </details>
    </>
  );
}
