"""Every plug-in Sieve has: those in the plugins folder and the uploaded ones."""

from dataclasses import dataclass, replace
from pathlib import Path

from app.plugins.store import PluginStore, Upload
from app.runner.manifest import PluginManifest, PluginRegistry


@dataclass(frozen=True)
class Plugin:
    manifest: PluginManifest
    enabled: bool
    # None for a plug-in in the plugins folder.
    upload: Upload | None = None


class PluginCatalog:
    """The API and the worker read the folder and the store again on every call, so a plug-in that
    was added, removed or turned off counts at once, without a restart. Without a store, there
    are only the plug-ins in the folder. Every method raises ManifestError for a manifest in the
    folder that can't be loaded."""

    def __init__(self, plugins_dir: Path, store: PluginStore | None):
        self.plugins_dir = plugins_dir
        self.store = store

    def built_in(self) -> list[PluginManifest]:
        return PluginRegistry.load(self.plugins_dir).all()

    def plugins(self) -> list[Plugin]:
        """Every plug-in by name, also those turned off."""
        off = self.store.off() if self.store else set()
        found = {m.name: Plugin(m, m.name not in off) for m in self.built_in()}
        for upload in self.store.added() if self.store else []:
            # A plug-in that came with an update of Sieve later wins over an uploaded one.
            name = upload.manifest.name
            manifest = replace(upload.manifest, image=upload.image)
            found.setdefault(name, Plugin(manifest, name not in off, upload))
        return [found[name] for name in sorted(found)]

    def enabled(self) -> PluginRegistry:
        """The plug-ins a scan can run."""
        return PluginRegistry([plugin.manifest for plugin in self.plugins() if plugin.enabled])
