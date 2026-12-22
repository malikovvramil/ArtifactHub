import { computerZone, FORMAT_NAMES, setTimeSettings, useTime, type TimeFormat } from "./time";

const ZONES = Intl.supportedValuesOf("timeZone").filter((z) => z !== "UTC");

/** How times are shown everywhere; the data itself stays UTC. */
export function TimeControl() {
  const { settings, utc, zone } = useTime();
  return (
    <span className={utc ? "timeset" : "timeset other"}
      title="Changes display only: stored values, filters, sorting and export stay UTC.">
      <span>{utc ? "Time" : `Times in ${zone}`}</span>
      <select aria-label="Time zone" value={settings.zone} onChange={(e) => setTimeSettings({ ...settings, zone: e.target.value })}>
        <option value="UTC">UTC</option>
        <option value="local">This computer ({computerZone()})</option>
        <optgroup label="All time zones">
          {ZONES.map((z) => <option key={z}>{z}</option>)}
        </optgroup>
      </select>
      <select aria-label="Date format" value={settings.format}
        onChange={(e) => setTimeSettings({ ...settings, format: e.target.value as TimeFormat })}>
        {Object.entries(FORMAT_NAMES).map(([value, name]) => <option key={value} value={value}>{name}</option>)}
      </select>
    </span>
  );
}
