"""Server-side plugin example. `register(api)` is called once at start-up when this plugin is enabled and
Python plugins are allowed. Handlers must be quick and must not raise; failures are logged, never fatal."""


def register(api):
    def on_event(event, data):
        api.logger.warning("%s: %s", event, {k: data.get(k) for k in ("name", "address", "cve", "title") if k in data})
        api.set("last_event", event)
    api.on("finding.critical", on_event)
    api.on("device.offline", on_event)
