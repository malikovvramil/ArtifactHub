"""Functions the UI may call. Only public methods of Bridge are exposed."""
import platform

APP_VERSION = "0.0.1"


class Bridge:
    def app_info(self) -> dict:
        return {"version": APP_VERSION, "python": platform.python_version()}
