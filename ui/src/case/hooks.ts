// The state of the case screen that loads or listens on its own. Each hook holds its effects in the
// order the screen calls them.
import { useEffect, useRef, useState } from "react";
import { api, listen, type Found, type MemoryPlugin } from "../api";
import { stopVt } from "../vt";

/** The last case that opened, and whether the folder in the field already holds one. */
export function useCaseFolders(folder: string, openFolder: string) {
  const [existing, setExisting] = useState(() => localStorage.getItem("caseFolder") ?? "");
  const [held, setHeld] = useState(false);

  // The last case that opened is not offered again once it is gone.
  useEffect(() => {
    const last = localStorage.getItem("caseFolder");
    if (!last) return;
    api.caseExists(last).then((there) => {
      if (there) return;
      localStorage.removeItem("caseFolder");
      setExisting((typed) => (typed === last ? "" : typed));
    }, () => {});
  }, []);
  useEffect(() => {
    let current = true;
    setHeld(false);
    if (folder) api.caseExists(folder).then((there) => current && setHeld(there), () => {});
    return () => {
      current = false;
    };
  }, [folder, openFolder]);

  return { existing, setExisting, held };
}

/** The memory plugins, those ticked, and whether symbols may be downloaded. */
export function useMemoryChoice(onError: (s: string) => void) {
  const [plugins, setPlugins] = useState<MemoryPlugin[]>([]);
  const [wanted, setWanted] = useState<Set<string>>(new Set());
  const [offline, setOffline] = useState(() => localStorage.getItem("memoryOffline") === "true");

  useEffect(() => {
    api.memoryPlugins().then((list) => {
      setPlugins(list);
      setWanted(new Set(list.filter((p) => p.quick).map((p) => p.id)));
    }, (e) => onError(String(e)));
  }, []);

  const keepOffline = (value: boolean) => {
    setOffline(value);
    localStorage.setItem("memoryOffline", String(value));
  };

  return { plugins, wanted, setWanted, offline, keepOffline };
}
export type MemoryChoice = ReturnType<typeof useMemoryChoice>;

/** Every disk tool, and those ticked for a folder run, whose disks are not listed beforehand. */
export function useToolChoice(onError: (s: string) => void) {
  const [tools, setTools] = useState<Found[]>([]);
  const [picked, setPicked] = useState<Set<string>>(new Set());

  useEffect(() => {
    api.toolList().then((list) => {
      setTools(list);
      setPicked(new Set(list.filter((t) => !t.optional).map((t) => t.id)));
    }, (e) => onError(String(e)));
  }, []);

  return { tools, picked, setPicked };
}
export type ToolChoice = ReturnType<typeof useToolChoice>;

/** One task of the screen at a time: its log, its failures and its Cancel button. */
export function useWork(onError: (s: string) => void) {
  const [log, setLog] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  // "Cancel" is offered for a job, not for merely opening a case.
  const [job, setJob] = useState<"" | "running" | "stopping">("");
  const [failed, setFailed] = useState<string[]>([]);
  // Cancel pressed before the job itself has started.
  const stopped = useRef(false);
  const mine = useRef(false);

  useEffect(() => {
    // Other screens report progress on the same channel.
    const stop = listen<string>("progress", (e) => {
      if (!mine.current) return;
      setLog((l) => [...l.slice(-300), e.payload]);
    });
    return () => void stop.then((f) => f());
  }, []);

  const work = async (task: () => Promise<void>, cancellable = false) => {
    setBusy(true);
    setJob(cancellable ? "running" : "");
    setFailed([]);
    stopped.current = false;
    mine.current = true;
    onError("");
    // Its list belongs to the case as it was.
    stopVt();
    try {
      await task();
    } catch (e) {
      onError(String(e));
    }
    mine.current = false;
    setBusy(false);
    setJob("");
  };

  const cancel = () => {
    stopped.current = true;
    setJob("stopping");
    api.cancel().catch((e) => onError(String(e)));
  };

  return { log, setLog, busy, job, failed, setFailed, stopped, work, cancel };
}
