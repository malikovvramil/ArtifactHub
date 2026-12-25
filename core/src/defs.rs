//! Tool definitions, one YAML file per parser in /defs, built into the program.
use include_dir::{include_dir, Dir};
use serde::{Deserialize, Serialize};

static DEFS: Dir = include_dir!("$CARGO_MANIFEST_DIR/../defs");

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Event {
    pub time: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Output {
    #[serde(rename = "match")]
    pub pattern: String,
    pub table: String,
    #[serde(default)]
    pub events: Vec<Event>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Tool {
    pub id: String,
    pub name: String,
    pub exe: String,
    #[serde(default = "one")]
    pub wave: u8,
    pub select: Vec<String>,
    #[serde(default)]
    pub also: Vec<String>,
    #[serde(default = "dir")]
    pub mode: String,
    pub args: Vec<String>,
    #[serde(default)]
    pub outputs: Vec<Output>,
    /// Load only the CSV files that `outputs` names.
    #[serde(default)]
    pub only_listed: bool,
    /// Runs only when asked for by id; never ticked for the examiner.
    #[serde(default)]
    pub optional: bool,
}

fn one() -> u8 {
    1
}
fn dir() -> String {
    "dir".into()
}

pub fn load_all() -> anyhow::Result<Vec<Tool>> {
    let mut tools = Vec::new();
    for file in DEFS.files() {
        tools.push(serde_yaml_ng::from_slice::<Tool>(file.contents())?);
    }
    tools.sort_by(|a, b| (a.wave, &a.id).cmp(&(b.wave, &b.id)));
    Ok(tools)
}
