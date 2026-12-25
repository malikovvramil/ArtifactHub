//! ntlm.pw: a free public lookup from NT hash to password, no key. A hash is as good as a
//! password, so only the first half of each is sent, and no names. https://ntlm.pw/docs
use crate::web;
use anyhow::{bail, Context, Result};

const URL: &str = "https://ntlm.pw/api/lookup?hashtype=nt";
/// The most hashes one request may hold.
pub const BATCH: usize = 500;
/// The fewest digits the service looks a hash up by.
const PREFIX: usize = 16;

pub enum Answer {
    /// The whole hash and its password, for each one the service knows.
    Found(Vec<(String, String)>),
    /// The free quota is used up; the seconds until it is filled again, where it says.
    Quota(Option<u64>),
}

/// Ask about up to `BATCH` hashes. What comes back still has to be checked against them.
pub fn ask(hashes: &[[u8; 16]]) -> Result<Answer> {
    if hashes.len() > BATCH {
        bail!("too many hashes for one request");
    }
    let (status, text) = web::curl(&config(hashes)).context("ntlm.pw could not be reached")?;
    read(status, &text)
}

/// curl's description of the request; `include` puts the answer's headers before its body.
fn config(hashes: &[[u8; 16]]) -> String {
    let lines: Vec<String> = hashes.iter().map(|h| h[..PREFIX / 2].iter().map(|b| format!("{b:02x}")).collect()).collect();
    format!("url = \"{URL}\"\ninclude\nheader = \"Content-Type: text/plain\"\ndata-binary = \"{}\"\n", lines.join("\\n"))
}

fn read(status: u16, text: &str) -> Result<Answer> {
    // A proxy can put a header block of its own first.
    let (mut head, mut body) = ("", text);
    while body.starts_with("HTTP/") {
        let Some(split) = body.split_once("\r\n\r\n") else { break };
        (head, body) = split;
    }
    Ok(match status {
        200 => Answer::Found(
            body.lines().filter_map(|l| l.split_once(':')).map(|(hash, password)| (hash.to_string(), password.to_string())).collect(),
        ),
        204 => Answer::Found(Vec::new()),
        429 => Answer::Quota(head.lines().find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("x-ratelimit-reset").then(|| value.trim().parse().ok())?
        })),
        other => bail!("ntlm.pw answered with status {other}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_half_of_each_hash_is_sent() {
        let text = config(&[[0xab; 16], [0x01; 16]]);
        assert!(text.contains("data-binary = \"abababababababab\\n0101010101010101\"\n"), "{text}");
    }

    #[test]
    fn answers_are_read() {
        let found = |status, text: &str| match read(status, text).unwrap() {
            Answer::Found(list) => list,
            Answer::Quota(_) => panic!("quota"),
        };
        let text = "HTTP/1.1 200 Connection established\r\n\r\nHTTP/1.1 200 OK\r\nServer: x\r\n\r\naa:made:up \nbb:\u{e9}\r\nnot a line\n";
        assert_eq!(found(200, text), [("aa".to_string(), "made:up ".to_string()), ("bb".to_string(), "\u{e9}".to_string())]);
        assert!(found(204, "HTTP/2 204 \r\n\r\n").is_empty());
        let quota = read(429, "HTTP/1.1 429 Too Many Requests\r\nX-RateLimit-Reset: 812\r\n\r\nslow down").unwrap();
        assert!(matches!(quota, Answer::Quota(Some(812))));
        assert!(matches!(read(429, "HTTP/1.1 429\r\n\r\n").unwrap(), Answer::Quota(None)));
        assert!(read(503, "HTTP/1.1 503\r\n\r\n").is_err());
    }
}
