import type { Kind } from "./api";

const FILE_COLUMN = /^(path|fullpath|filename|executablename|programname|program|localpath|targetpath|absolutepath|exeinfo|targetname|imagepath|sourcefile|sourcefilename|sourcename|command)$/i;
const USER_COLUMN = /^(user|username|user_name)$/i;

/** What a cell can be traced as, judged from its column and text; null when tracing makes no sense. */
export function traceAs(column: string, value: string): { kind: Kind; value: string } | null {
  const text = value.trim();
  if (!text || text.length > 400) return null;
  // Plain numbers, yes/no and times match far too much to be worth following.
  if (/^(-?\d+([.,]\d+)?|true|false|yes|no)$/i.test(text) || /^\d{4}-\d{2}-\d{2}/.test(text)) return null;
  if (USER_COLUMN.test(column)) return { kind: "user", value: text.split("\\").pop()!.replace(/\s*\(S-1-[\d-]+\)$/, "") };
  if (FILE_COLUMN.test(column) || /\\[^\\/:*?"<>|]+\.[A-Za-z0-9]{1,5}$/.test(text)) return { kind: "file", value: text };
  return { kind: "value", value: text };
}
