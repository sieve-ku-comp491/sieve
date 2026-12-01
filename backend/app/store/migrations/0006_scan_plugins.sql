-- The analyzer plug-ins a scan asked for, by name (POST /scans, plugins). The worker runs those
-- of them that read the languages of the checkout. Empty runs every plug-in for its languages,
-- as every scan did before.
ALTER TABLE scans ADD COLUMN plugins text[] CHECK (plugins IS NULL OR cardinality(plugins) > 0);
