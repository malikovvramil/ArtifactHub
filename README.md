# ArtifactHub

One Windows app for Eric Zimmerman's forensic tools: import an AD1 image or a
triage folder, run the parsers side by side, and search everything in one place.

## Build and run

Needs Rust, Visual Studio C++ Build Tools, Node, the .NET runtime the tools use,
and the tools themselves (Chocolatey install or a `tools\` folder).

```powershell
npm --prefix ui install
npm --prefix ui run build
cargo build --release
.\target\release\artifacthub.exe
```

Command line: `.\target\release\ah.exe <evidence> <case folder>`

Tool definitions are in `defs\`, one YAML file per parser.
