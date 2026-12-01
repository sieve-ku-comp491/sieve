-- The analyzer plug-ins a scan asked for, by name (POST /scans, plugins). The worker runs those
-- of them that read the languages of the checkout. NULL runs every plug-in for its languages, as
-- every scan did before, and the CHECK refuses an empty list.
ALTER TABLE scans ADD COLUMN plugins text[] CHECK (plugins IS NULL OR cardinality(plugins) > 0);
