//! What time this computer kept: the time zone it was set to, and whether its clock agreed with
//! a network capture, which was timed by another machine.
use crate::case::Case;
use crate::ingest;
use anyhow::Result;
use serde::Serialize;

#[derive(Serialize, Debug, PartialEq)]
pub struct Clock {
    /// The time zone set on the computer; empty when the registry was not read.
    pub zone: String,
    /// Minutes ahead of UTC that were in force (daylight time included).
    pub offset: Option<i64>,
    pub capture: Option<Skew>,
}

/// How far the computer's times are from the capture's.
#[derive(Serialize, Debug, PartialEq)]
pub struct Skew {
    /// Positive: the computer is ahead.
    pub minutes: i64,
    /// Connections seen by both that say so.
    pub connections: i64,
}

pub fn report(case: &Case) -> Result<Clock> {
    let mut clock = Clock { zone: String::new(), offset: None, capture: None };
    let has = |table: &str, wanted: &[&str]| -> Result<bool> {
        let columns = ingest::columns(case, table)?;
        Ok(wanted.iter().all(|w| columns.iter().any(|c| c == w)))
    };
    if has("recmd_registry", &["KeyPath", "ValueName", "ValueData"])? {
        let mut stmt = case.db.prepare(
            "SELECT ValueName, CAST(ValueData AS VARCHAR) FROM recmd_registry
             WHERE lower(KeyPath) LIKE '%controlset001\\control\\timezoneinformation'
               AND ValueName IN ('TimeZoneKeyName', 'ActiveTimeBias')",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))?;
        for row in rows {
            let (name, value) = row?;
            let value = value.unwrap_or_default();
            if name == "TimeZoneKeyName" {
                clock.zone = value.trim_end_matches('\0').to_string();
            } else if let Ok(bias) = value.trim().parse::<i64>() {
                // Stored as the minutes to add to local time to get UTC, sometimes unsigned.
                let bias = if bias > i64::from(i32::MAX) { bias - (1 << 32) } else { bias };
                clock.offset = Some(-bias);
            }
        }
    }
    if has("evtxecmd_evtx", &["RemoteHost", "TimeCreated"])? && has("pcap_conversations", &["Start", "Source", "SourcePort"])? {
        clock.capture = skew(case)?;
    }
    Ok(clock)
}

/// A connection keeps its address and port on both ends, so an event naming them is the same
/// moment as the capture's first packet of it. Most must agree, or nothing is said.
fn skew(case: &Case) -> Result<Option<Skew>> {
    const ENDPOINT: &str = r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):([1-9]\d{0,4})";
    let sql = format!(
        "WITH host AS (
             SELECT row_number() OVER () AS event, regexp_extract(CAST(RemoteHost AS VARCHAR), '{ENDPOINT}', 1) AS ip,
                    regexp_extract(CAST(RemoteHost AS VARCHAR), '{ENDPOINT}', 2) AS port,
                    try_cast(left(CAST(TimeCreated AS VARCHAR), 19) AS TIMESTAMP) AS t
             FROM evtxecmd_evtx WHERE regexp_matches(CAST(RemoteHost AS VARCHAR), '{ENDPOINT}')
         ), wire AS (
             SELECT CAST(Source AS VARCHAR) AS ip, CAST(SourcePort AS VARCHAR) AS port,
                    try_cast(left(CAST(Start AS VARCHAR), 19) AS TIMESTAMP) AS t
             FROM pcap_conversations
         ), nearest AS (
             SELECT epoch(h.t) - epoch(w.t) AS apart
             FROM host h JOIN wire w ON h.ip = w.ip AND h.port = w.port
             WHERE abs(epoch(h.t) - epoch(w.t)) <= 14 * 3600
             QUALIFY row_number() OVER (PARTITION BY h.event ORDER BY abs(epoch(h.t) - epoch(w.t))) = 1
         ), middle AS (SELECT median(apart) AS apart FROM nearest)
         SELECT CAST(any_value(m.apart) AS DOUBLE), count(*), count(*) FILTER (WHERE abs(n.apart - m.apart) <= 120)
         FROM nearest n, middle m"
    );
    let (apart, total, agree): (Option<f64>, i64, i64) =
        case.db.query_row(&sql, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    Ok(apart
        .filter(|_| total >= 3 && agree * 10 >= total * 7)
        .map(|apart| Skew { minutes: (apart / 60.0).round() as i64, connections: agree }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_an_hour_ahead_of_the_capture_is_seen() {
        let dir = std::env::temp_dir().join(format!("ah-clock-{}-{:?}", std::process::id(), std::thread::current().id()));
        let case = Case::open(&dir).unwrap();
        assert_eq!(report(&case).unwrap(), Clock { zone: String::new(), offset: None, capture: None });
        case.db.execute_batch(
            r"CREATE TABLE recmd_registry(KeyPath VARCHAR, ValueName VARCHAR, ValueData VARCHAR);
              INSERT INTO recmd_registry VALUES
                ('X\ControlSet001\Control\TimeZoneInformation', 'TimeZoneKeyName', 'Pacific Standard Time'),
                ('X\ControlSet001\Control\TimeZoneInformation', 'ActiveTimeBias', '420'),
                ('X\ControlSet002\Control\TimeZoneInformation', 'ActiveTimeBias', '0');
              CREATE TABLE evtxecmd_evtx(RemoteHost VARCHAR, TimeCreated VARCHAR);
              CREATE TABLE pcap_conversations(Start VARCHAR, Source VARCHAR, SourcePort VARCHAR);
              INSERT INTO pcap_conversations SELECT '2030-01-01 10:00:0' || i || '.100000', '192.0.2.7', CAST(40000 + i AS VARCHAR) FROM range(5) t(i);
              INSERT INTO evtxecmd_evtx SELECT '192.0.2.7:' || (40000 + i), '2030-01-01 11:00:0' || i || '.1234567' FROM range(5) t(i);
              INSERT INTO evtxecmd_evtx VALUES ('192.0.2.7', '2030-01-01 18:00:00'), ('192.0.2.7:0', '2030-01-01 18:00:00');",
        ).unwrap();
        let found = report(&case).unwrap();
        assert_eq!((found.zone.as_str(), found.offset), ("Pacific Standard Time", Some(-420)));
        assert_eq!(found.capture, Some(Skew { minutes: 60, connections: 5 }));
        // Times that do not agree with each other say nothing about the clock.
        case.db.execute_batch("UPDATE evtxecmd_evtx SET TimeCreated = '2030-01-01 10:30:00' WHERE RemoteHost IN ('192.0.2.7:40000', '192.0.2.7:40001')").unwrap();
        assert_eq!(report(&case).unwrap().capture, None);
        drop(case);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
