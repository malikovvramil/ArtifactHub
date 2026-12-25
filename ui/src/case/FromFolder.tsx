// A whole folder of evidence: choose it, look at the plan, run it.
import { api, pick, type Plan } from "../api";
import type { Tab } from "../App";
import { PlanView } from "../Plan";
import { ChooseAll, Group, OnlineChecks, PluginChecks, SECRETS, ToolChecks } from "./Choices";
import type { CaseRun } from "./common";
import type { MemoryChoice, ToolChoice } from "./hooks";

type Props = {
  run: CaseRun;
  plan?: Plan;
  setPlan: (plan: Plan | undefined) => void;
  evidence: string;
  memory: MemoryChoice;
  toolChoice: ToolChoice;
  allOffline: boolean;
  onOpened: (folder: string, next?: Tab) => void;
};

export function FromFolder({ run, plan, setPlan, evidence, memory, toolChoice, allOffline, onOpened }: Props) {
  const { folder, busy, work, openCase, setLog, setFailed, onError } = run;
  const { plugins, wanted, setWanted, offline, keepOffline } = memory;
  const { tools, picked, setPicked } = toolChoice;
  const secrets = plugins.some((p) => p.group === SECRETS);
  const usual = tools.filter((t) => !t.optional);
  const planned = (what: "disk" | "memory") => !!plan?.items.some((i) => i.include && i.kind === what);

  // The whole folder at once: first what it holds, then, on "Run", all of it side by side.
  const addFolder = async () => {
    const picked = await pick({ directory: true, defaultPath: plan?.folder || evidence || undefined });
    if (typeof picked !== "string") return;
    await work(async () => {
      setPlan(undefined);
      setLog([]);
      setPlan(await api.planFolder(picked, folder));
      setLog([]);
    });
  };
  const runPlan = () =>
    work(async () => {
      if (!plan) return;
      setLog([]);
      await openCase(folder, true);
      const started = await api.planRun(folder, plan, [...picked], [...wanted], offline);
      setPlan(undefined);
      setFailed(started.notes);
      // Read again: the case may have new computers.
      onOpened(folder, "Case");
    });

  return (
    <>
      <div className="row cs-pick">
        <button className={plan ? undefined : "primary"} disabled={busy || !folder}
          onClick={() => addFolder().catch((e) => onError(String(e)))}>{plan ? "Choose another folder…" : "Choose evidence folder…"}</button>
        <span className="note">The disks, memory images and captures in it are found and read together.</span>
      </div>
      {plan && (
        <PlanView plan={plan} setPlan={setPlan} busy={busy} offline={offline} setOffline={keepOffline} onRun={runPlan}
          ready={!planned("disk") || picked.size > 0}>
          {planned("disk") && (
            <Group title="On each disk" hint={`${usual.filter((t) => picked.has(t.id)).length} of ${usual.length} ticked; one with nothing to read is skipped`}>
              <ChooseAll ids={usual.map((t) => t.id)} have={picked} set={setPicked} busy={busy} />
              <ToolChecks list={usual} have={picked} set={setPicked} counted={false} busy={busy} />
            </Group>
          )}
          {planned("memory") && (
            <Group title="On each memory image">
              <ChooseAll ids={plugins.filter((p) => p.id !== "info" && p.group !== SECRETS).map((p) => p.id)} have={wanted} set={setWanted} busy={busy}
                extra={secrets ? " plugins (password hashes and secrets are ticked separately)" : " plugins"} />
              <PluginChecks list={plugins.filter((p) => p.quick)} wanted={wanted} setWanted={setWanted} busy={busy} />
              <details>
                <summary>More plugins ({plugins.filter((p) => !p.quick).length})</summary>
                <PluginChecks list={plugins.filter((p) => !p.quick)} wanted={wanted} setWanted={setWanted} busy={busy} />
              </details>
            </Group>
          )}
          {planned("disk") && <OnlineChecks list={tools.filter((t) => t.optional)} have={picked} set={setPicked} counted={false} busy={busy} allOffline={allOffline} />}
        </PlanView>
      )}
    </>
  );
}
