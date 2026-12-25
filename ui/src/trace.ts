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

const PATH_COLUMN = /^(path|sourcefile|sourcefilename|sourcename|fullpath|targetpath|filepath|localpath|imagepath|savedas)$/i;

/** The path a cell points at, ready for the file viewer; null when it does not look like a file. */
export function filePath(column: string, value: string): string | null {
  let text = value.trim().replace(/^"([^"]*)"$/, "$1").replace(/^'(.*)'$/, "$1").trim();
  if (!text || text.length > 1000 || /[\u0000-\u001f]/.test(text)) return null;
  const listed = PATH_COLUMN.test(column);
  // Files the case made itself, such as saved attachments.
  if (/^case:/i.test(text)) return listed && text.length > 5 ? text : null;
  if (/^file:/i.test(text)) {
    // Only local files; a server name would point outside the evidence.
    const local = /^file:\/\/\/(.+)$/i.exec(text);
    if (!local) return null;
    try {
      text = decodeURIComponent(local[1]);
    } catch {
      return null;
    }
  }
  // Prefetch writes a volume id where the drive letter would be.
  text = text.replace(/^\\\?\?\\/, "").replace(/^\\VOLUME\{[^}]*\}\\/i, "");
  // Web addresses and other schemes (a drive letter is a single character).
  if (/^[a-z][a-z0-9+.-]+:/i.test(text) || /^www\./i.test(text)) return null;
  // Numbers, dates, network shares, registry keys, unexpanded variables and known-folder ids.
  if (/^-?\d+([.,]\d+)?$/.test(text) || /^\d{4}-\d{2}-\d{2}([ T]|$)/.test(text) || /^\d{1,2}\/\d{1,2}\/\d{2,4}/.test(text)) return null;
  if (/^(\\\\|\/\/|HKEY_|HK(LM|CU|CR|U)\\|ROOT\\|%|\{)/i.test(text)) return null;
  // Characters no file name can hold, a second colon, or a list of several paths.
  if (/["*?<>|]/.test(text) || text.slice(2).includes(":") || /,\s*(\\|[a-z]:)/i.test(text)) return null;
  const named = /\.[A-Za-z0-9_~]{1,10}$/.test(text);
  // A program followed by its arguments is a command line, not a file.
  if (/\.(exe|com|bat|cmd|scr|msi)\s+(\/\S|--?[a-z]|[a-z]:\\|%)/i.test(text)) return null;
  if (!named && /\.(exe|com|bat|cmd|scr|msi)\s/i.test(text)) return null;
  const separated = /[\\/]/.test(text);
  if (/[\\/]$/.test(text)) return null;
  if (listed) return separated || named ? text : null;
  if (/^(application|text|image|audio|video|multipart|message)\/[\w.+-]+$/i.test(text)) return null;
  return separated && named ? text : null;
}
