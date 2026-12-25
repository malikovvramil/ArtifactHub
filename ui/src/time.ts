// How times are shown. Display only: stored values, filters, sorting and export stay UTC.
import { useSyncExternalStore } from "react";

export type TimeFormat = "iso" | "dmy" | "mdy";
/** zone: "UTC", "local" (this computer's) or an IANA name. */
export type TimeSettings = { zone: string; format: TimeFormat };

export const FORMAT_NAMES: Record<TimeFormat, string> = { iso: "YYYY-MM-DD", dmy: "DD/MM/YYYY", mdy: "MM/DD/YYYY" };

export const computerZone = () => Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
export const zoneOf = (s: TimeSettings) => (s.zone === "local" ? computerZone() : s.zone);

const formatters = new Map<string, Intl.DateTimeFormat>();
function formatter(zone: string) {
  let found = formatters.get(zone);
  if (!found) {
    found = new Intl.DateTimeFormat("en-US", {
      timeZone: zone, hourCycle: "h23",
      year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
    });
    formatters.set(zone, found);
  }
  return found;
}

/** Year, month, day, hour, minute, second. */
export type Wall = [number, number, number, number, number, number];

const utcMs = ([y, mo, d, h, mi, s]: Wall) => {
  const date = new Date(Date.UTC(2000, mo - 1, d, h, mi, s));
  date.setUTCFullYear(y, mo - 1, d); // Date.UTC would read years below 100 as 19xx.
  return date.getTime();
};

/** The clock reading in a zone at a moment. */
export function wallAt(ms: number, zone: string): Wall {
  const parts: Record<string, number> = {};
  for (const { type, value } of formatter(zone).formatToParts(ms)) parts[type] = Number(value);
  return [parts.year, parts.month, parts.day, parts.hour, parts.minute, parts.second];
}

/** The moment at which the clocks of a zone read this (whole seconds). */
export function zoneToUtcMs(wall: Wall, zone: string): number {
  const naive = utcMs(wall);
  if (zone === "UTC") return naive;
  const offset = (at: number) => utcMs(wallAt(at, zone)) - at;
  const first = naive - offset(naive);
  return naive - offset(first);
}

const pad = (n: number, width = 2) => String(n).padStart(width, "0");

export function formatWall([y, mo, d, h, mi, s]: Wall, format: TimeFormat, fraction = "", seconds = true): string {
  const date =
    format === "dmy" ? `${pad(d)}/${pad(mo)}/${pad(y, 4)}`
      : format === "mdy" ? `${pad(mo)}/${pad(d)}/${pad(y, 4)}`
      : `${pad(y, 4)}-${pad(mo)}-${pad(d)}`;
  return `${date} ${pad(h)}:${pad(mi)}${seconds ? `:${pad(s)}${fraction}` : ""}`;
}

// The whole value must be one time; a date inside a longer text is left as it is.
const TIME = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::(\d{2})(\.\d+)?)?(?:Z| UTC|\+00:00)?$/;

export const isTime = (value: string) => TIME.test(value.trim());
/** Already in the evidence computer's local time, so never shifted or rewritten. */
export const isLocalColumn = (column: string) => /local/i.test(column);

/** A stored UTC time in the chosen zone and format; anything else comes back unchanged. */
export function shownTime(value: string, settings: TimeSettings): string {
  const zone = zoneOf(settings);
  if (zone === "UTC" && settings.format === "iso") return value;
  const m = TIME.exec(value.trim());
  if (!m) return value;
  const wall = [m[1], m[2], m[3], m[4], m[5], m[6] ?? "0"].map(Number) as Wall;
  if (wall[1] < 1 || wall[1] > 12 || wall[2] < 1 || wall[2] > 31 || wall[3] > 23 || wall[4] > 59 || wall[5] > 60) return value;
  const there = zone === "UTC" ? wall : wallAt(utcMs(wall), zone);
  return formatWall(there, settings.format, m[7] ?? "", m[6] !== undefined);
}

/** A value on its way to the decoder: times say that they are UTC. */
export const markUtc = (value: string, column: string) =>
  isTime(value) && !isLocalColumn(column) && !/(Z|UTC|\+00:00)$/.test(value.trim()) ? `${value.trim()} UTC` : value;

function read(): TimeSettings {
  const settings: TimeSettings = { zone: "UTC", format: "iso" };
  try {
    const zone = localStorage.getItem("timeZone");
    const format = localStorage.getItem("timeFormat");
    if (format === "dmy" || format === "mdy") settings.format = format;
    if (zone) {
      if (zone !== "local") formatter(zone); // Throws for a zone this computer does not know.
      settings.zone = zone;
    }
  } catch {
    // No storage or an unknown zone: UTC.
  }
  return settings;
}

let current = read();
const listeners = new Set<() => void>();
const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => void listeners.delete(listener);
};

export function setTimeSettings(next: TimeSettings) {
  current = next;
  localStorage.setItem("timeZone", next.zone);
  localStorage.setItem("timeFormat", next.format);
  listeners.forEach((listener) => listener());
}

/** EvtxECmd writes the fields it takes out of an event's XML still escaped ("&gt;" for ">"). */
function unescaped(value: string, column: string): string {
  if (!/^(ExecutableInfo|PayloadData\d)$/.test(column) || !value.includes("&")) return value;
  return value.replace(/&gt;/g, ">").replace(/&lt;/g, "<").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, "&");
}

export function useTime() {
  const settings = useSyncExternalStore(subscribe, () => current);
  const zone = zoneOf(settings);
  const utc = zone === "UTC";
  return {
    settings,
    zone,
    utc,
    /** A cell or field as it should appear. */
    show: (value: string | null | undefined, column = "") =>
      !value ? "" : isLocalColumn(column) ? value : shownTime(unescaped(value, column), settings),
    /** The zone to write beside a column or field whose times were shifted; "" when nothing was. */
    tag: (column: string, values: (string | null | undefined)[]) =>
      !utc && !isLocalColumn(column) && values.some((v) => v && isTime(v)) ? zone : "",
  };
}
