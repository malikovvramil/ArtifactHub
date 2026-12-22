// Turns a path as people write or paste it into paths below the root of one hive file.

const ROOT = /^(?:computer\\)?(?:registry::)?(HKEY_LOCAL_MACHINE|HKLM|HKEY_CURRENT_USER|HKCU|HKEY_USERS|HKU|HKEY_CLASSES_ROOT|HKCR):?(?:\\|$)/i;
const HIVE = /^(?:SYSTEM|SOFTWARE|SAM|SECURITY|NTUSER\.DAT|UsrClass\.dat)(?:\\|$)/i;

export const join = (key: string, name: string) => (key ? `${key}\\${name}` : name);

/** The likeliest reading first; the caller takes the first one the hive has. */
export function candidates(typed: string, controlSet: string): string[] {
  let path = typed.trim();
  if (/^".*"$/.test(path) || /^\[.*\]$/.test(path)) path = path.slice(1, -1);
  // Some key names hold "/" ("MIME\Database\...\text/xml"), so it separates only when "\" is not used.
  if (!path.includes("\\")) path = path.replace(/\//g, "\\");
  path = path.replace(/\\{2,}/g, "\\").replace(/^\\|\\$/g, "");

  const root = ROOT.exec(path)?.[1].toUpperCase();
  path = path.replace(ROOT, "");
  if (root === "HKU" || root === "HKEY_USERS") path = path.replace(/^(?:S-1-[\d-]+(?:_Classes)?|\.DEFAULT)(?:\\|$)/i, "");

  let list: string[];
  if (root === "HKCR" || root === "HKEY_CLASSES_ROOT") list = [join("Classes", path), path];
  else if (!HIVE.test(path)) list = [path];
  else {
    const without = path.replace(HIVE, "");
    // After HKLM the next part names the hive file itself.
    list = root === "HKLM" || root === "HKEY_LOCAL_MACHINE" ? [without, path] : [path, without];
  }
  return [...new Set(list.map((p) => p.replace(/^CurrentControlSet(?=\\|$)/i, controlSet).replace(/\\$/, "")))];
}

/** Places worth a button; "CCS" stands for the control set in use. */
export const QUICK: [string, string][] = [
  // SYSTEM
  ["Network interfaces (DHCP, IP)", "CCS\\Services\\Tcpip\\Parameters\\Interfaces"],
  ["Computer name", "CCS\\Control\\ComputerName\\ComputerName"],
  ["Time zone", "CCS\\Control\\TimeZoneInformation"],
  ["Shutdown time", "CCS\\Control\\Windows"],
  ["USB storage", "CCS\\Enum\\USBSTOR"],
  ["USB devices", "CCS\\Enum\\USB"],
  ["Mounted devices", "MountedDevices"],
  ["Services", "CCS\\Services"],
  // SOFTWARE
  ["Windows version", "Microsoft\\Windows NT\\CurrentVersion"],
  ["User profiles", "Microsoft\\Windows NT\\CurrentVersion\\ProfileList"],
  ["Networks", "Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles"],
  ["Run at start", "Microsoft\\Windows\\CurrentVersion\\Run"],
  ["Uninstall", "Microsoft\\Windows\\CurrentVersion\\Uninstall"],
  ["Uninstall (32-bit)", "WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall"],
  // NTUSER.DAT
  ["Run at start", "Software\\Microsoft\\Windows\\CurrentVersion\\Run"],
  ["Uninstall", "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall"],
  ["Recent documents", "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs"],
  ["Typed paths", "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths"],
  ["Run box history", "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU"],
  ["UserAssist", "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist"],
  ["Mounted by user", "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2"],
  // SAM
  ["Local users", "SAM\\Domains\\Account\\Users"],
];
