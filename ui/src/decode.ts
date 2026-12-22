// Pure conversions for the decoder tab. No imports, so `node` can run them directly.

/** A moment as 100-nanosecond ticks since 1970-01-01 UTC. */
export type Ticks = bigint;

const SECOND = 10_000_000n;
const DAY_TICKS = 864_000_000_000;

// Seconds from 1970 back (negative) or forward to where each clock starts.
const FILETIME_EPOCH = -11_644_473_600n;
const COCOA_EPOCH = 978_307_200n;
const HFS_EPOCH = -2_082_844_800n;
const OLE_EPOCH = -2_209_161_600n;
const DOTNET_EPOCH = -62_135_596_800n;

const floorDiv = (a: bigint, b: bigint) => a / b - (a % b < 0n ? 1n : 0n);
const pad = (n: number | bigint, width = 2) => String(n).padStart(width, "0");
const hex2 = (n: number) => n.toString(16).padStart(2, "0").toUpperCase();

/** "YYYY-MM-DD HH:MM:SS[.fffffff]", or null outside years 1–9999. */
export function formatTicks(ticks: Ticks): string | null {
  const seconds = floorDiv(ticks, SECOND);
  const fraction = ticks - seconds * SECOND;
  const date = new Date(Number(seconds) * 1000);
  const year = date.getUTCFullYear();
  if (!(year >= 1 && year <= 9999)) return null;
  const text = date.toISOString().slice(0, 19).replace("T", " ");
  return fraction ? `${text}.${pad(fraction, 7)}` : text;
}

const yearOf = (ticks: Ticks) => Number(formatTicks(ticks)?.slice(0, 4) ?? 0);
const plausible = (ticks: Ticks) => yearOf(ticks) >= 1971 && yearOf(ticks) <= 2100;
const likely = (text: string) => Number(text.slice(0, 4)) >= 1995 && Number(text.slice(0, 4)) <= 2035;

// ---------- bytes ----------

/** Hex as copied from a hex view, a registry export or written in one piece; null when it is not that. */
export function parseHex(input: string): Uint8Array | null {
  let text = input.trim().replace(/^hex(\([0-9a-f]+\))?:/i, "").replace(/\\\s*\r?\n\s*/g, "").replace(/\\x/gi, " ").trim();
  if (/^0x[0-9a-f]+$/i.test(text)) return null; // A number, not bytes in file order.
  text = text.replace(/\b0x(?=[0-9a-f]{2}\b)/gi, "");
  let tokens = text.split(/[\s,:]+/).filter(Boolean);
  if (tokens.length === 1 && /^[0-9a-f]{2}(-[0-9a-f]{2})+$/i.test(tokens[0])) tokens = tokens[0].split("-");
  if (!tokens.length || !tokens.every((t) => t.length % 2 === 0 && /^[0-9a-f]+$/i.test(t))) return null;
  const joined = tokens.join("");
  return Uint8Array.from(joined.match(/../g)!, (b) => parseInt(b, 16));
}

export const toHex = (bytes: Uint8Array) => Array.from(bytes, hex2).join(" ");

const unsigned = (bytes: Uint8Array, little: boolean) =>
  (little ? [...bytes].reverse() : [...bytes]).reduce((n, b) => (n << 8n) | BigInt(b), 0n);

const toBytes = (value: bigint, length: number, little: boolean) => {
  const bytes = new Uint8Array(length);
  for (let i = 0; i < length; i++) bytes[little ? i : length - 1 - i] = Number((value >> BigInt(8 * i)) & 0xffn);
  return bytes;
};

export const utf8 = (text: string) => new TextEncoder().encode(text);
export const utf16le = (text: string) => {
  const bytes = new Uint8Array(text.length * 2);
  for (let i = 0; i < text.length; i++) {
    bytes[i * 2] = text.charCodeAt(i) & 0xff;
    bytes[i * 2 + 1] = text.charCodeAt(i) >> 8;
  }
  return bytes;
};

/** The bytes as readable text, or null when they are not text in this encoding. */
export function asText(bytes: Uint8Array, encoding: "utf-8" | "utf-16le"): string | null {
  if (!bytes.length || (encoding === "utf-16le" && bytes.length % 2)) return null;
  let text: string;
  try {
    text = new TextDecoder(encoding, { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
  text = text.replace(/\0+$/, "");
  if (!text || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\ufffd\ue000-\uf8ff]/.test(text)) return null;
  // Any pair of bytes is some UTF-16 character; keep it only when it looks like a real text.
  if (encoding === "utf-16le") {
    const usual = [...text].filter((c) => c < "\u0530" || (c >= "\u2000" && c < "\u2070")).length;
    if (usual / [...text].length < 0.7) return null;
  }
  return text;
}

export function base64Encode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary);
}

export function base64Decode(input: string): Uint8Array | null {
  const text = input.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (text.length < 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(text) || text.length % 4 === 1 || (text.endsWith("=") && text.length % 4)) return null;
  try {
    return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

export const rot13 = (text: string) =>
  text.replace(/[a-z]/gi, (c) => {
    const base = c <= "Z" ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });

/** "S-1-5-21-…" from the binary form stored in SAM, event data and the registry. */
export function sidFromBytes(bytes: Uint8Array): string | null {
  if (bytes.length < 8 || bytes[0] !== 1 || bytes[1] > 15 || bytes.length !== 8 + 4 * bytes[1]) return null;
  const parts = [unsigned(bytes.subarray(2, 8), false)];
  for (let at = 8; at < bytes.length; at += 4) parts.push(unsigned(bytes.subarray(at, at + 4), true));
  return `S-1-${parts.join("-")}`;
}

export function sidToBytes(sid: string): Uint8Array | null {
  const match = /^S-1-(\d{1,14})((?:-\d{1,10}){0,15})$/i.exec(sid.trim());
  if (!match) return null;
  const subs = match[2].split("-").slice(1).map(BigInt);
  if (subs.some((s) => s > 0xffffffffn)) return null;
  return new Uint8Array([1, subs.length, ...toBytes(BigInt(match[1]), 6, false), ...subs.flatMap((s) => [...toBytes(s, 4, true)])]);
}

// The first three groups of a Windows GUID are stored little-endian, the rest in order.
const GUID_ORDER = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];

export function guidFromBytes(bytes: Uint8Array): string | null {
  if (bytes.length !== 16) return null;
  const h = GUID_ORDER.map((i) => hex2(bytes[i])).join("");
  return `{${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}}`;
}

export function guidToBytes(guid: string): Uint8Array | null {
  const match = /^\{?([0-9a-f]{8})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{12})\}?$/i.exec(guid.trim());
  if (!match) return null;
  const ordered = match.slice(1).join("").match(/../g)!.map((b) => parseInt(b, 16));
  const bytes = new Uint8Array(16);
  GUID_ORDER.forEach((at, i) => (bytes[at] = ordered[i]));
  return bytes;
}

// ---------- reading a number or bytes as a time ----------

export type TimeReading = {
  name: string;
  /** UTC, "YYYY-MM-DD HH:MM:SS[.fffffff]"; with `local`, the clock reading as stored. */
  utc: string;
  /** The format stores a clock reading without a time zone. */
  local?: boolean;
};

function fromDos(value: number): string | null {
  const [date, time] = [value >>> 16, value & 0xffff];
  const y = 1980 + (date >> 9), mo = (date >> 5) & 15, d = date & 31;
  const h = time >> 11, mi = (time >> 5) & 63, s = (time & 31) * 2;
  if (mo < 1 || mo > 12 || d < 1 || d > new Date(Date.UTC(y, mo, 0)).getUTCDate() || h > 23 || mi > 59 || s > 59) return null;
  return `${y}-${pad(mo)}-${pad(d)} ${pad(h)}:${pad(mi)}:${pad(s)}`;
}

function toDos(ticks: Ticks): number | null {
  const text = formatTicks(ticks);
  if (!text) return null;
  const [y, mo, d, h, mi, s] = text.slice(0, 19).split(/[- :]/).map(Number);
  if (y < 1980 || y > 2107) return null;
  return ((((y - 1980) << 9) | (mo << 5) | d) * 0x10000 + ((h << 11) | (mi << 5) | (s >> 1))) >>> 0;
}

const oleTicks = (days: number): Ticks => OLE_EPOCH * SECOND + BigInt(Math.round(days * DAY_TICKS));

/** SYSTEMTIME: eight little-endian words, as in NetworkList DateCreated. */
function fromSystemTime(bytes: Uint8Array): string | null {
  const [y, mo, weekday, d, h, mi, s, ms] = Array.from({ length: 8 }, (_, i) => bytes[i * 2] | (bytes[i * 2 + 1] << 8));
  if (y < 1971 || y > 2100 || mo < 1 || mo > 12 || weekday > 6 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 59 || ms > 999) return null;
  return `${y}-${pad(mo)}-${pad(d)} ${pad(h)}:${pad(mi)}:${pad(s)}${ms ? `.${pad(ms, 3)}` : ""}`;
}

/** Every way the input makes sense as a time, the most likely ones first. */
export function readTimes(input: string): TimeReading[] {
  const found: TimeReading[] = [];
  const add = (name: string, ticks: Ticks) => {
    if (plausible(ticks)) found.push({ name, utc: formatTicks(ticks)! });
  };
  const clock = (name: string, text: string | null) => {
    if (text) found.push({ name, utc: text, local: true });
  };

  const integer = (n: bigint, how = "") => {
    add(`Unix seconds${how}`, n * SECOND);
    add(`Unix milliseconds${how}`, n * 10_000n);
    add(`Unix microseconds${how}`, n * 10n);
    add(`Unix nanoseconds${how}`, n / 100n);
    add(`Windows FILETIME${how}`, n + FILETIME_EPOCH * SECOND);
    add(`Chrome / WebKit${how}`, n * 10n + FILETIME_EPOCH * SECOND);
    add(`Mac Cocoa (2001)${how}`, (n + COCOA_EPOCH) * SECOND);
    add(`HFS+ (1904)${how}`, (n + HFS_EPOCH) * SECOND);
    add(`.NET ticks${how}`, n + DOTNET_EPOCH * SECOND);
    if (n < 100_000n) add(`OLE automation date${how}`, oleTicks(Number(n)));
    if (n > 0xffffn && n <= 0xffffffffn) clock(`FAT / DOS date-time${how}`, fromDos(Number(n)));
  };

  // Registry editors write "0x5768a4cc (1466475724)".
  const text = input.trim().replace(/^(0x[0-9a-f]+)\s*\(\d+\)$/i, "$1");
  if (/^\d{1,20}$/.test(text)) integer(BigInt(text));
  else if (/^\d{1,12}\.\d+$/.test(text)) {
    const [whole, rest] = text.split(".");
    const seconds = BigInt(whole) * SECOND + BigInt(rest.slice(0, 7).padEnd(7, "0"));
    add("Unix seconds", seconds);
    add("Mac Cocoa (2001)", seconds + COCOA_EPOCH * SECOND);
    add("HFS+ (1904)", seconds + HFS_EPOCH * SECOND);
    add("OLE automation date", oleTicks(Number(text)));
  } else if (/^0x[0-9a-f]{1,16}$/i.test(text)) integer(BigInt(text), " (hex number)");

  const bytes = parseHex(text);
  if (bytes?.length === 4) {
    for (const [order, little] of [["little-endian", true], ["big-endian", false]] as const) {
      const n = unsigned(bytes, little);
      add(`Unix seconds, hex ${order}`, n * SECOND);
      add(`HFS+ (1904), hex ${order}`, (n + HFS_EPOCH) * SECOND);
      add(`Mac Cocoa (2001), hex ${order}`, (n + COCOA_EPOCH) * SECOND);
    }
    const word = Number(unsigned(bytes, true));
    clock("FAT date-time, bytes as time then date", fromDos(word));
    clock("FAT date-time, bytes as date then time", fromDos(((word << 16) | (word >>> 16)) >>> 0));
  } else if (bytes?.length === 8) {
    for (const [order, little] of [["little-endian", true], ["big-endian", false]] as const) {
      const n = unsigned(bytes, little);
      add(`Windows FILETIME, ${order} bytes`, n + FILETIME_EPOCH * SECOND);
      add(`Unix seconds, ${order} bytes`, n * SECOND);
      add(`Unix milliseconds, ${order} bytes`, n * 10_000n);
      add(`Unix microseconds, ${order} bytes`, n * 10n);
      add(`Chrome / WebKit, ${order} bytes`, n * 10n + FILETIME_EPOCH * SECOND);
      add(`.NET ticks, ${order} bytes`, n + DOTNET_EPOCH * SECOND);
      const real = new DataView(bytes.slice().buffer).getFloat64(0, little);
      if (real > 25_000 && real < 80_000) add(`OLE automation date, ${order} bytes`, oleTicks(real));
    }
  } else if (bytes?.length === 16) {
    clock("SYSTEMTIME (16 bytes)", fromSystemTime(bytes));
  }
  return found.sort((a, b) => Number(likely(b.utc)) - Number(likely(a.utc)));
}

// ---------- a date and time as every encoding ----------

export type Clock = {
  /** Year, month, day, hour, minute, second. */
  wall: [number, number, number, number, number, number];
  /** 100 ns units after the second. */
  fraction: number;
  /** Minutes ahead of UTC when the text states it; undefined when it does not. */
  offset?: number;
};

/** A typed or pasted date; "1/2/2016" is read day first unless `order` says otherwise. */
export function parseDate(input: string, order: "dmy" | "mdy" = "dmy"): Clock | null {
  const match = /^(?:(\d{4})-(\d{1,2})-(\d{1,2})|(\d{1,2})([/.])(\d{1,2})\5(\d{4}))(?:(?:[ T]|, ?)(\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?)?\s*(Z|UTC|(?:UTC|GMT)?[+-]\d{1,2}(?::?\d{2})?)?$/i.exec(input.trim());
  if (!match) return null;
  const [, isoY, isoM, isoD, first, separator, second, y, h, mi, s, fraction, zone] = match;
  const monthFirst = separator === "/" && order === "mdy";
  const wall: Clock["wall"] = [
    Number(isoY ?? y),
    Number(isoM ?? (monthFirst ? first : second)),
    Number(isoD ?? (monthFirst ? second : first)),
    Number(h ?? 0), Number(mi ?? 0), Number(s ?? 0),
  ];
  const [year, month, day, hour, minute, sec] = wall;
  if (year < 1 || month < 1 || month > 12 || hour > 23 || minute > 59 || sec > 59) return null;
  if (day < 1 || day > new Date(Date.UTC(year, month, 0)).getUTCDate()) return null;
  let offset: number | undefined;
  if (zone) {
    const shift = /([+-])(\d{1,2}):?(\d{2})?$/.exec(zone);
    offset = shift ? (shift[1] === "-" ? -1 : 1) * (Number(shift[2]) * 60 + Number(shift[3] ?? 0)) : 0;
  }
  return { wall, fraction: Number((fraction ?? "").slice(0, 7).padEnd(7, "0")), offset };
}

export type Encoding = { name: string; value: string };

const seconds = (ticks: Ticks) => floorDiv(ticks, SECOND);

/** Seconds (or days) with only as many decimals as the moment needs. */
const decimal = (ticks: Ticks) => {
  const whole = seconds(ticks);
  const rest = ticks - whole * SECOND;
  return rest && whole >= 0n ? `${whole}.${pad(rest, 7).replace(/0+$/, "")}` : String(whole);
};

export function encodeTime(ticks: Ticks): Encoding[] {
  const out: Encoding[] = [];
  const add = (name: string, value: bigint | number | string) => out.push({ name, value: String(value) });
  const unix = seconds(ticks);
  add("Unix seconds", unix);
  add("Unix milliseconds", floorDiv(ticks, 10_000n));
  add("Unix microseconds", floorDiv(ticks, 10n));
  add("Unix nanoseconds", ticks * 100n);
  if (unix >= 0n && unix <= 0xffffffffn) {
    add("Unix seconds, hex big-endian", toHex(toBytes(unix, 4, false)));
    add("Unix seconds, hex little-endian", toHex(toBytes(unix, 4, true)));
  }
  const filetime = ticks - FILETIME_EPOCH * SECOND;
  if (filetime >= 0n) {
    add("Windows FILETIME", filetime);
    add("Windows FILETIME, hex number", `0x${filetime.toString(16).toUpperCase().padStart(16, "0")}`);
    add("Windows FILETIME, little-endian bytes", toHex(toBytes(filetime, 8, true)));
    add("Chrome / WebKit", filetime / 10n);
  }
  add("Mac Cocoa (2001)", decimal(ticks - COCOA_EPOCH * SECOND));
  add("HFS+ (1904)", seconds(ticks - HFS_EPOCH * SECOND));
  add("OLE automation date", String(Number((Number(ticks - OLE_EPOCH * SECOND) / DAY_TICKS).toFixed(10))));
  add(".NET ticks", ticks - DOTNET_EPOCH * SECOND);
  const dos = toDos(ticks);
  if (dos !== null) {
    add("FAT / DOS date-time (2 s steps)", `0x${dos.toString(16).toUpperCase().padStart(8, "0")}`);
    add("FAT bytes on disk (time then date)", toHex(toBytes(BigInt(dos), 4, true)));
  }
  return out;
}

// ---------- text ----------

export type Reading = { name: string; value: string; note?: string };

/** What the input decodes to; only the readings that give something sensible. */
export function decodeText(input: string): Reading[] {
  const found: Reading[] = [];
  const add = (name: string, value: string | null, note?: string) => {
    if (value !== null && value !== "" && value !== input) found.push({ name, value, note });
  };
  const trimmed = input.trim();
  if (!trimmed) return found;

  const bytes = parseHex(trimmed);
  // A run of digits is mostly meant as a number, so its byte values would only be noise.
  const digits = /^\d+$/.test(trimmed);
  if (bytes) {
    add("Hex → text (UTF-8)", asText(bytes, "utf-8"));
    add("Hex → text (UTF-16LE)", asText(bytes, "utf-16le"));
    add("Binary SID", sidFromBytes(bytes));
    add("GUID from bytes", guidFromBytes(bytes));
    if (bytes.length === 4) {
      add("IPv4 address", bytes.join("."));
      add("IPv4 address, bytes reversed", [...bytes].reverse().join("."));
    }
    if (!digits && bytes.length >= 2 && bytes.length <= 8) {
      add("Number, little-endian", String(unsigned(bytes, true)));
      add("Number, big-endian", String(unsigned(bytes, false)));
    }
  }
  if (/^\d{1,20}$/.test(trimmed)) add("Number → hex", `0x${BigInt(trimmed).toString(16).toUpperCase()}`);
  if (/^0x[0-9a-f]{1,32}$/i.test(trimmed)) add("Hex number → decimal", String(BigInt(trimmed)));

  const sid = sidToBytes(trimmed);
  if (sid) add("SID → bytes", toHex(sid));
  const guid = guidToBytes(trimmed);
  if (guid) add("GUID → bytes", toHex(guid));

  const decoded = base64Decode(trimmed);
  if (decoded) {
    const narrow = asText(decoded, "utf-8");
    const wide = asText(decoded, "utf-16le");
    add("Base64 → text (UTF-8)", narrow);
    add("Base64 → text (UTF-16LE)", wide, "PowerShell -EncodedCommand uses this");
    if (narrow === null && wide === null && (trimmed.length >= 16 || trimmed.endsWith("="))) add("Base64 → bytes", toHex(decoded));
  }
  if (/%[0-9a-f]{2}/i.test(trimmed)) {
    // Byte by byte, so one broken escape does not hide the rest.
    add("URL decoded", trimmed.replace(/(%[0-9a-f]{2})+/gi, (run) => new TextDecoder().decode(parseHex(run.replace(/%/g, " "))!)));
  }
  if (!bytes && /[a-z]/i.test(trimmed)) add("ROT13", rot13(input), "UserAssist names are stored like this");
  const reversed = [...input].reverse().join("");
  add("Reversed text", reversed);
  if (!digits && bytes && bytes.length > 1) add("Reversed bytes", toHex(bytes.slice().reverse()));
  return found;
}

/** The input written in other ways. */
export function encodeText(input: string): Reading[] {
  if (!input) return [];
  let url: string | null = null;
  try {
    url = encodeURIComponent(input);
  } catch {
    // A lone surrogate cannot be URL encoded.
  }
  const out: Reading[] = [
    { name: "Text → Base64 (UTF-8)", value: base64Encode(utf8(input)) },
    { name: "Text → Base64 (UTF-16LE)", value: base64Encode(utf16le(input)) },
    { name: "Text → hex (UTF-8)", value: toHex(utf8(input)) },
    { name: "Text → hex (UTF-16LE)", value: toHex(utf16le(input)) },
  ];
  if (url !== null && url !== input) out.push({ name: "URL encoded", value: url });
  return out;
}

/** "0x5A" or "90"; null when it is not one byte. */
export function parseKey(text: string): number | null {
  const key = text.trim();
  return /^(0x[0-9a-f]{1,2}|\d{1,3})$/i.test(key) && Number(key) <= 255 ? Number(key) : null;
}

/** XOR over the bytes when the input is hex, else over its UTF-8 bytes. */
export function xor(input: string, key: number): Reading[] {
  const bytes = (parseHex(input) ?? utf8(input)).map((b) => b ^ key);
  if (!bytes.length) return [];
  const label = `XOR 0x${hex2(key)}`;
  const readable = asText(bytes, "utf-8") ?? Array.from(bytes, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : "·")).join("");
  return [
    { name: `${label} → text`, value: readable },
    { name: `${label} → bytes`, value: toHex(bytes) },
  ];
}
