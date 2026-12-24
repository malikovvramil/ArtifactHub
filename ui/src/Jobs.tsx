import { useEffect, useState } from "react";
import { active, api, listen, type Job } from "./api";
import { Busy } from "./Busy";
import "./jobs.css";

const KINDS: Record<Job["kind"], string> = { disk: "Disk", memory: "Memory", network: "Network", added: "Added files" };
const ENDED: Record<string, string> = { done: "Done", failed: "Failed", cancelled: "Cancelled" };

/** The runs that are waiting, going on or ended, kept up with their events. */
export function useJobs(): Job[] {
  const [jobs, setJobs] = useState<Job[]>([]);
  useEffect(() => {
    let heard = false;
    const stop = listen<Job[]>("jobs", (e) => {
      heard = true;
      setJobs(e.payload);
    });
    // What was going on already, unless an event has told it since.
    stop.then(() => api.jobs()).then((list) => !heard && setJobs(list), () => {});
    return () => void stop.then((f) => f());
  }, []);
  return jobs;
}

/** One line for each run, with its own "Cancel". In sight on every tab. */
export function Jobs({ jobs, onError }: { jobs: Job[]; onError: (s: string) => void }) {
  const [stopping, setStopping] = useState(new Set<number>());
  // Folded away, the runs take one line; they go on, and the line still says how many do.
  const [folded, setFolded] = useState(() => localStorage.getItem("jobsFolded") === "1");
  if (!jobs.length) return null;
  const fold = (next: boolean) => {
    localStorage.setItem("jobsFolded", next ? "1" : "0");
    setFolded(next);
  };
  const running = jobs.filter((j) => active(j)).length;
  const failed = jobs.filter((j) => j.state === "failed").length;
  const head = (
    <div className="jobs-head">
      <span className="note" role="status">
        {jobs.length} {jobs.length === 1 ? "run" : "runs"}
        {running > 0 && `, ${running} going on or waiting`}
        {failed > 0 && `, ${failed} failed`}
      </span>
      <button aria-expanded={!folded} onClick={() => fold(!folded)}>{folded ? "Show" : "Hide"}</button>
    </div>
  );
  if (folded) return <div className="jobs" aria-label="Runs">{head}</div>;
  const cancel = (id: number) => {
    setStopping((s) => new Set(s).add(id));
    api.jobCancel(id).catch((e) => onError(String(e)));
  };
  return (
    <div className="jobs" aria-label="Runs">
      {head}
      {jobs.map((job) => {
        const what = `${job.computer} · ${KINDS[job.kind]}`;
        if (job.state === "running") {
          return <Busy key={job.id} label={what} line={job.line} cancelling={stopping.has(job.id)} onCancel={() => cancel(job.id)} />;
        }
        return (
          <div key={job.id} className="job">
            <span title={job.source}>{what}</span>
            <span className="note">
              {job.state === "waiting"
                ? "Waiting for its turn"
                : `${ENDED[job.state]} in ${Math.round(job.seconds)} s`}
            </span>
            {job.problems.length > 0 && (
              <details className={job.state === "failed" ? "error" : undefined} open={job.state === "failed"}>
                <summary>{job.problems.length} failed, skipped or left out</summary>
                <ul>{job.problems.map((p, i) => <li key={i}>{p}</li>)}</ul>
              </details>
            )}
            {active(job)
              ? <button disabled={stopping.has(job.id)} onClick={() => cancel(job.id)}>Cancel</button>
              : <button onClick={() => api.jobDismiss(job.id).catch((e) => onError(String(e)))}>Dismiss</button>}
          </div>
        );
      })}
    </div>
  );
}
