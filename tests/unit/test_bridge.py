from app.bridge import APP_VERSION, Bridge


def test_app_info():
    assert Bridge().app_info()["version"] == APP_VERSION
