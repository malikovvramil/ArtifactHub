# Third-party notices

ArtifactHub is released under the MIT License (see `LICENSE`). The following
work is used in it or adapted for it.

## ad1-viewer

`core/src/ad1.rs` adapts its knowledge of the AD1 format from
[ad1-viewer](https://github.com/anir0y/ad1-viewer), MIT License,
Copyright (c) 2026 Animesh Roy:

```text
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Libraries and tools

Rust crates and npm packages are fetched at build time and keep their own
licences; `Cargo.lock` and `ui/package-lock.json` list them.

Eric Zimmerman's tools, Volatility 3, YARA-X, YARA Forge rules, Sigma rules and
Wireshark are **not** part of this repository. You download them yourself, under
their own licences (see the README).
