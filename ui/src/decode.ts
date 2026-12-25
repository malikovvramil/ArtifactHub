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

/** The key's bytes: "90" or "0x5A" is one byte, longer 0x... is several, and anything else is the
 *  text itself, repeated over the data. Null when there is no usable key. */
export function parseKey(text: string): Uint8Array | null {
  const key = text.trim();
  if (!key) return null;
  if (/^\d{1,3}$/.test(key) && Number(key) <= 255) return Uint8Array.of(Number(key));
  if (/^0x/i.test(key)) {
    const digits = key.slice(2);
    if (!/^[0-9a-f]+$/i.test(digits)) return null;
    return parseHex(digits.length % 2 ? `0${digits}` : digits);
  }
  return utf8(key);
}

/** XOR over the bytes when the input is hex, else over its UTF-8 bytes. */
export function xor(input: string, key: Uint8Array): Reading[] {
  const bytes = (parseHex(input) ?? utf8(input)).map((b, i) => b ^ key[i % key.length]);
  if (!bytes.length || !key.length) return [];
  const label = key.length === 1 ? `XOR 0x${hex2(key[0])}` : `XOR with ${key.length}-byte key`;
  const readable = asText(bytes, "utf-8") ?? Array.from(bytes, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : "·")).join("");
  return [
    { name: `${label} → text`, value: readable },
    { name: `${label} → bytes`, value: toHex(bytes) },
  ];
}

// ---------- layer by layer ----------
// The input is hostile: it is only ever cut up and converted, never run, and every size is bounded.

export type Layer = { name: string; value: string };

export const MAX_CHARS = 16_000_000;
const MAX_BYTES = 8_000_000;
const MAX_LAYERS = 8;

type Format = "gzip" | "deflate" | "deflate-raw";

/** Null when the bytes are not such a stream. Output past the limit is cut off, so a bomb stays small. */
async function inflate(bytes: Uint8Array, format: Format): Promise<Uint8Array | null> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    const reader = new Blob([bytes as Uint8Array<ArrayBuffer>]).stream().pipeThrough(new DecompressionStream(format)).getReader();
    while (size < MAX_BYTES) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      size += value.length;
    }
    if (size >= MAX_BYTES) await reader.cancel();
  } catch {
    return null;
  }
  const out = new Uint8Array(Math.min(size, MAX_BYTES));
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk.subarray(0, out.length - at), at);
    at = Math.min(out.length, at + chunk.length);
  }
  return out;
}

function readText(bytes: Uint8Array): [string, string] | null {
  const narrow = asText(bytes, "utf-8");
  if (narrow !== null) return [narrow, "UTF-8"];
  const wide = asText(bytes, "utf-16le");
  return wide === null ? null : [wide, "UTF-16LE"];
}

/** What a run of bytes holds: text, compressed text, or a program. */
async function unpack(bytes: Uint8Array, from: string): Promise<(Layer & { binary?: boolean }) | null> {
  const magic: Format | null = bytes[0] === 0x1f && bytes[1] === 0x8b ? "gzip"
    : bytes[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(bytes[1]) ? "deflate" : null;
  const plain = magic ? null : readText(bytes);
  if (plain) return { name: `${from} → text (${plain[1]})`, value: plain[0] };
  // PowerShell's DeflateStream writes no header, so it can only be tried.
  const format = magic ?? "deflate-raw";
  const out = await inflate(bytes, format);
  if (out?.length) {
    const text = readText(out);
    const cut = out.length === MAX_BYTES ? ", cut off" : "";
    if (text) return { name: `${from} → ${format} → text (${text[1]}${cut})`, value: text[0] };
    if (magic) return { name: `${from} → ${format} → bytes (${out.length}${cut})`, value: toHex(out.subarray(0, 512)), binary: true };
  }
  const kind = bytes[0] === 0x4d && bytes[1] === 0x5a ? "Windows program (MZ)" : bytes[0] === 0x50 && bytes[1] === 0x4b ? "ZIP archive" : null;
  return kind ? { name: `${from} → ${kind}, ${bytes.length} bytes, first 512 shown`, value: toHex(bytes.subarray(0, 512)), binary: true } : null;
}

/** A script's strings put back together: 'ht'+'tp' and cmd's ^ are only there to be missed. */
const joined = (text: string) => text.replace(/(["'])[ \t]{0,8}\+[ \t]{0,8}\1/g, "").replace(/\^(?=[^\s^])/g, "");

/** .Replace('!','4'), -replace '!','4' and .split('!').join('4'), taken literally. */
function substitutions(text: string): [string, string][] {
  const q = `(?:'([^'\\r\\n]{0,16})'|"([^"\\r\\n]{0,16})")`;
  const call = new RegExp(`(?:\\.replace(?:all)?\\s*\\(\\s*${q}\\s*,\\s*${q}|-[ci]?replace\\s*${q}\\s*,\\s*${q}|\\.split\\s*\\(\\s*${q}\\s*\\)\\s*\\.join\\s*\\(\\s*${q})`, "gi");
  const found: [string, string][] = [];
  for (const m of text.matchAll(call)) {
    // Exactly two of the groups matched: what is replaced, and with what.
    const [from, to] = m.slice(1).filter((v) => v !== undefined);
    if (from) found.push([from, to]);
    if (found.length === 10) break;
  }
  return found;
}

function substitute(text: string, pairs: [string, string][]): string {
  for (const [from, to] of pairs) {
    const next = text.split(from).join(to);
    if (next.length <= MAX_CHARS) text = next;
  }
  return text;
}

const asBytes = (text: string): [string, Uint8Array | null][] => [["Hex", parseHex(text)], ["Base64", base64Decode(text)]];

// ---------- strings that were only broken apart ----------

const quoted = (value: string) => (value.includes("'") ? `"${value}"` : `'${value}'`);

/** [char]72 written for a letter. */
const chars = (text: string) =>
  text.replace(/\[char\]\s{0,4}\(?\s{0,4}(0x[0-9a-f]{1,2}|\d{1,3})\s{0,4}\)?/gi, (all, code) => {
    const n = Number(code);
    return n >= 32 && n < 127 ? quoted(String.fromCharCode(n)) : all;
  });

/** "{1}{0}" -f 'b','a' */
function formatted(text: string): string {
  const item = `(?:'[^'\\r\\n]{0,200}'|"[^"\\r\\n]{0,200}")`;
  const call = new RegExp(`(["'])((?:(?!\\1)[^\\r\\n]){3,600})\\1\\s{0,4}-f\\s{0,4}(${item}(?:\\s{0,4},\\s{0,4}${item}){0,80})`, "gi");
  return text.replace(call, (all, _quote, format: string, list: string) => {
    if (!/\{\d{1,2}\}/.test(format)) return all;
    const values = (list.match(new RegExp(item, "g")) ?? []).map((v) => v.slice(1, -1));
    const value = format.replace(/\{(\d{1,2})\}/g, (hole, i) => values[Number(i)] ?? hole);
    return value.length <= 20_000 ? quoted(value) : all;
  });
}

/** $a = 'ht'; $b = 'tp'; ... $a + $b */
function variables(text: string): string {
  const values = new Map<string, string | null>();
  for (const m of text.matchAll(/\$(\w{1,40})\s{0,4}=\s{0,4}(?:'([^'\r\n]{0,200})'|"([^"$`\r\n]{0,200})")(?=\s{0,8}(?:;|\r|\n|$))/g)) {
    const name = m[1].toLowerCase();
    const value = m[2] ?? m[3];
    // Set twice with different text: which one holds cannot be told without running it.
    values.set(name, values.has(name) && values.get(name) !== value ? null : value);
    if (values.size > 200) break;
  }
  if (!values.size) return text;
  const put = (all: string, name: string) => {
    const value = values.get(name.toLowerCase());
    return value === null || value === undefined ? all : quoted(value);
  };
  return text.replace(/\$(\w{1,40})(?=\s{0,4}\+(?![+=]))/g, put).replace(/(?<=(?<!\+)\+\s{0,4})\$(\w{1,40})\b/g, put);
}

/** Backticks, carets, [char], -f, variables and 'a'+'b': what only breaks words apart. */
export function tidy(text: string): string {
  if (text.length > MAX_CHARS) return text;
  // A backtick before these letters is an escape such as a new line, not camouflage.
  let out = text.replace(/(?<=[A-Za-z-])`(?![0abefnrtv])(?=[A-Za-z-])/g, "");
  if ((out.match(/[A-Za-z]\^(?=[A-Za-z])/g)?.length ?? 0) >= 3) out = out.replace(/(?<=[A-Za-z"\/])\^(?=[A-Za-z"\/])/g, "");
  const next = variables(formatted(chars(out)));
  // Quotes are only dropped where two strings are really added together.
  const added = next.replace(/(["'])[ \t]{0,8}\+[ \t]{0,8}\1/g, "");
  return added.length <= MAX_CHARS ? added : text;
}

// ---------- keys the script names itself ----------

type Key = { label: string; bytes: Uint8Array };
type Context = { number: number | null; keys: Key[] };

/** What one layer says about how a later one is locked: -bxor with a number, or with a repeated text. */
function learn(text: string, context: Context) {
  const number = /-bxor\s{0,4}(0x[0-9a-f]{1,2}|\d{1,3})\b/i.exec(text);
  if (number && Number(number[1]) <= 255) context.number = Number(number[1]);
  if (!/-bxor/i.test(text)) return;
  const add = (label: string, bytes: Uint8Array) => {
    if (context.keys.length < 8 && bytes.length > 1 && !context.keys.some((k) => k.label === label)) context.keys.push({ label, bytes });
  };
  const string = `(?:'([^'\\r\\n]{2,128})'|"([^"$\\r\\n]{2,128})")`;
  // Text turned into bytes is the likeliest key, then whatever a variable or -Key was given.
  for (const pattern of [`GetBytes\\(\\s{0,4}${string}`, `(?:\\$\\w{0,40}key\\w{0,40}|-key)\\s{0,4}[=\\s]\\s{0,4}${string}`, `\\$\\w{1,40}\\s{0,4}=\\s{0,4}${string}`]) {
    for (const m of text.matchAll(new RegExp(pattern, "gi"))) {
      const value = m[1] ?? m[2];
      add(`"${value.length > 40 ? `${value.slice(0, 40)}…` : value}"`, utf8(value));
      if (context.keys.length === 8) return;
    }
  }
  const list = /\$\w{0,40}key\w{0,40}\s{0,4}=\s{0,4}(?:\[byte\[\]\]\s{0,4})?[(@]{0,3}\s{0,4}((?:(?:0x[0-9a-f]{1,2}|\d{1,3})\s{0,4},\s{0,4}){1,63}(?:0x[0-9a-f]{1,2}|\d{1,3}))/i.exec(text);
  if (list) add("byte list", Uint8Array.from(list[1].split(","), (n) => Number(n.trim())));
}

const unlock = (bytes: Uint8Array, key: Uint8Array) => bytes.map((b, i) => b ^ key[i % key.length]);

/** One encoded piece, with the XOR keys the script names if the plain bytes say nothing. */
async function peelPiece(piece: string, context: Context, min: number) {
  for (const [how, bytes] of asBytes(piece)) {
    if (!bytes) continue;
    // With keys to try, a few stray characters from the locked bytes must not count as an answer.
    const least = context.keys.length ? 16 : min;
    const plain = await unpack(bytes, how);
    if (plain && (plain.binary || plain.value.length >= least)) return plain;
    if (context.number !== null) {
      const key = context.number;
      const layer = await unpack(bytes.map((b) => b ^ key), `${how} → XOR ${key}`);
      if (layer && (layer.binary || layer.value.length >= min)) return layer;
    }
    for (const key of context.keys) {
      const layer = await unpack(unlock(bytes, key.bytes), `${how} → XOR with ${key.label}`);
      // A wrong key gives noise, which does not read as text of any length.
      if (layer && (layer.binary || layer.value.length >= 16)) return layer;
    }
  }
  return null;
}

// PowerShell takes any beginning of -EncodedCommand, plus -ec, with - / or a typographic dash.
const ENCODED = /(?:^|[\s"'])[-/\u2013\u2014\u2015](?:ec|e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:nd?)?)?)?)?)?)?)?)?)?)?)?)?)[\s:]{1,8}["']?([A-Za-z0-9+/]{8,}={0,2})/i;

async function nextLayer(text: string, context: Context): Promise<(Layer & { binary?: boolean }) | null> {
  const clean = tidy(text);
  const plain = joined(clean);
  const command = ENCODED.exec(plain);
  if (command) {
    const bytes = base64Decode(command[1]);
    const layer = bytes && (await unpack(bytes, "-EncodedCommand → Base64"));
    if (layer) return layer;
  }

  learn(plain, context);
  const key = context.number;
  const whole = await peelPiece(plain.trim(), context, 4);
  if (whole) return whole;

  // An encoded piece inside a script: quoted strings first, then long bare runs.
  const pairs = substitutions(plain);
  const pieces = [
    ...[...plain.matchAll(/'([^'\r\n]*)'|"([^"\r\n]*)"/g)].map((m) => m[1] ?? m[2]),
    ...plain.split(/[^A-Za-z0-9+/]+/).filter((p) => p.length >= 24),
  ].filter((p) => p.length >= 16).sort((a, b) => b.length - a.length).slice(0, 12);
  for (const piece of pieces) {
    const changed = substitute(piece, pairs);
    if (changed !== piece) {
      const used = pairs.filter(([from]) => piece.includes(from)).map(([from, to]) => `'${from}'→'${to}'`).join(", ");
      const layer = await peelPiece(changed, context, 4);
      if (layer) return { ...layer, name: `Replace ${used} → ${layer.name}` };
    }
    const layer = await peelPiece(piece, context, 8);
    if (layer) return layer;
  }

  const codes = /(?:\b\d{1,3}\s{0,4},\s{0,4}){7,}\d{1,3}\b/.exec(plain)?.[0].split(",").map(Number);
  if (codes?.every((n) => n <= 255)) {
    const bytes = Uint8Array.from(codes, (n) => (key === null ? n : n ^ key));
    const layer = await unpack(bytes, key === null ? "Character codes" : `Character codes → XOR ${key}`);
    if (layer) return layer;
  }

  if (clean !== text) return { name: "Strings put back together", value: clean };

  if (/%[0-9a-f]{2}/i.test(text)) {
    const value = text.replace(/(%[0-9a-f]{2})+/gi, (run) => new TextDecoder().decode(parseHex(run.replace(/%/g, " "))!));
    if (value !== text) return { name: "URL decoded", value };
  }
  return null;
}

/** Undo one encoding after another, as far as it goes. Empty when there is nothing to undo. */
export async function layers(input: string): Promise<Layer[]> {
  const found: Layer[] = [];
  if (input.length > MAX_CHARS) return found;
  const seen = new Set([input]);
  let text = input;
  // A key named in an outer layer stays known for the inner ones.
  const context: Context = { number: null, keys: [] };
  while (found.length < MAX_LAYERS) {
    const layer = await nextLayer(text, context);
    if (!layer || seen.has(layer.value)) break;
    found.push({ name: layer.name, value: layer.value });
    if (layer.binary) break;
    seen.add(layer.value);
    text = layer.value;
  }
  return found;
}

// ---------- what to look for elsewhere ----------

export type Indicator = { kind: "URL" | "Domain" | "IPv4" | "0x address" | "MD5" | "SHA-1" | "SHA-256"; value: string };

// Endings that are also file types or object members (.zip, .sh, .py, .id, .name) are left out.
const TLDS = new Set(("com net org edu gov mil int info biz ru su cn hk tw jp kr in ir tr az ge ua by kz uz de fr uk nl be es it pt pl cz sk " +
  "ro bg gr hu at ch se no fi dk ee lv lt eu us ca mx br ar cl co au nz za ng ke eg sa ae il pk bd vn th my sg ph " +
  "io ai me tv cc ws to tk ml ga cf gq pw fm ly gg la st vc sx nu onion xyz top site online shop club live link click " +
  "space store tech website fun icu buzz cyou sbs cfd quest rest monster app dev cloud digital world today life pro").split(" "));

const HASHES: Record<number, Indicator["kind"]> = { 32: "MD5", 40: "SHA-1", 64: "SHA-256" };

/** URLs, hosts, addresses and hashes anywhere in the texts, each once. */
export function indicators(texts: string[]): Indicator[] {
  const found = new Map<string, Indicator>();
  const add = (kind: Indicator["kind"], value: string) => {
    const key = `${kind} ${value.toLowerCase()}`;
    if (found.size < 300 && !found.has(key)) found.set(key, { kind, value });
  };
  const host = (name: string) => {
    const labels = name.split(".");
    const tld = labels[labels.length - 1];
    // "System.Net" is a .NET name, not a site.
    if (labels.length > 1 && labels.every((l) => /^[a-z0-9_-]{1,63}$/i.test(l)) && TLDS.has(tld) && !/^System\./.test(name)) add("Domain", name);
  };
  for (const whole of texts) {
    const text = whole.slice(0, MAX_CHARS);
    for (const variant of new Set([text, joined(tidy(text))])) {
      for (const [url] of variant.matchAll(/\b(?:https?|ftps?|wss?|tcp|file):\/\/[^\s"'<>`|^{}]{1,2000}/gi)) {
        const clean = url.replace(/[.,;:!?)\]\\]+$/, "");
        add("URL", clean);
        const at = /:\/\/(?:[^/?#@]*@)?([^/?#:\\]+)/.exec(clean)?.[1];
        if (at && !/^[\d.]+$/.test(at)) add("Domain", at);
      }
      for (const [token] of variant.matchAll(/[A-Za-z0-9_.-]+/g)) {
        if (token.includes(".") && token.length <= 253) host(token.replace(/^[.-]+|[.-]+$/g, ""));
      }
      for (const [ip] of variant.matchAll(/(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\.?\d)/g)) add("IPv4", ip);
      for (const [address] of variant.matchAll(/\b0x(?:[0-9a-f]{64}|[0-9a-f]{40})\b/gi)) add("0x address", address);
      for (const [hash] of variant.matchAll(/(?<![0-9a-z])[0-9a-f]{32,64}(?![0-9a-z])/gi)) {
        if (HASHES[hash.length]) add(HASHES[hash.length], hash);
      }
    }
  }
  const order = ["URL", "Domain", "IPv4", "0x address", "SHA-256", "SHA-1", "MD5"];
  return [...found.values()].sort((a, b) => order.indexOf(a.kind) - order.indexOf(b.kind));
}
