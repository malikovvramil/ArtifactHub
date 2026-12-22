import "./hidden.css";
import { useEffect, useState } from "react";
import { api, type Finding } from "./api";

/** Warnings about what a file hides, with a way to open the hidden part. */
export function Hidden({ path, onOpen }: { path: string; onOpen: (casePath: string) => void }) {
  const [found, setFound] = useState<Finding[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    let current = true;
    setFound([]);
    setError("");
    api.fileInspect(path).then(
      (list) => current && setFound(list),
      (e) => current && setError(String(e)),
    );
    return () => void (current = false);
  }, [path]);

  const take = (offset: number) => {
    setError("");
    api.fileCarve(path, offset).then(onOpen, (e) => setError(String(e)));
  };

  if (!found.length && !error) return null;
  return (
    <div className="hidden-found" role="status">
      {error && <p className="error">{error}</p>}
      {found.map((f, i) => (
        <p key={i}>
          <strong className={f.severity === "low" ? undefined : "bad"}>{f.reason}</strong>
          {f.offset !== null && ` · ${f.kind}, ${f.length.toLocaleString()} bytes at offset ${f.offset.toLocaleString()}`}
          {f.preview && <code> {f.preview}</code>}
          {f.offset !== null && <button onClick={() => take(f.offset!)}>Open hidden part</button>}
        </p>
      ))}
    </div>
  );
}
