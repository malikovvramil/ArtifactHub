// The counts in progress lines (see core): "name finished in 2 s (3/8)", "Extracting: 40 of 900".
const COUNT = /\((\d+)\/(\d+)\)|^(?:Extracting|MalwareBazaar|Signatures): (\d+) of (\d+)$/;

type Props = { label: string; line?: string; onCancel?: () => void; cancelling?: boolean };

/** A running job: how far it is where the step can be counted, else only that it is alive. */
export function Busy({ label, line = "", onCancel, cancelling }: Props) {
  const found = COUNT.exec(line);
  const done = Number(found?.[1] ?? found?.[3]);
  const total = Number(found?.[2] ?? found?.[4]);
  const counted = !cancelling && total > 0;
  return (
    <div className="busy" role="status">
      <span>{cancelling ? "Cancelling…" : label}</span>
      {counted
        ? <><progress value={done} max={total} /><span>{done.toLocaleString()} / {total.toLocaleString()}</span></>
        : <progress />}
      {onCancel && <button disabled={cancelling} onClick={onCancel}>Cancel</button>}
      <span className="last" title={line}>{line}</span>
    </div>
  );
}
