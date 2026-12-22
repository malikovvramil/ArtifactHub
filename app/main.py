import argparse
import sys
from pathlib import Path

import webview

from app.bridge import Bridge

UI = Path(__file__).resolve().parent.parent / "ui" / "dist" / "index.html"


def main() -> int:
    parser = argparse.ArgumentParser(prog="ArtifactHub")
    parser.add_argument("--smoke", action="store_true", help="open, check the UI bridge, close")
    args = parser.parse_args()

    if not UI.exists():
        print("UI is not built. Run: npm --prefix ui run build", file=sys.stderr)
        return 1

    # The page is passed as a string, so no local HTTP server or port is opened.
    window = webview.create_window(
        "ArtifactHub", html=UI.read_text(encoding="utf-8"), js_api=Bridge(),
        width=1200, height=800,
    )
    result = {"text": ""}

    def smoke() -> None:
        import time
        for _ in range(50):
            text = window.evaluate_js("document.getElementById('status')?.textContent") or ""
            if "Python" in text:
                result["text"] = text
                break
            time.sleep(0.2)
        window.destroy()

    webview.start(smoke if args.smoke else None)
    if args.smoke:
        print(result["text"] or "bridge did not answer")
        return 0 if result["text"] else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
