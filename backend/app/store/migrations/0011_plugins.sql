-- Plug-ins added, removed and turned off while Sieve runs (requirement N5; docs/interfaces.md,
-- Adding and removing a plug-in).

-- The adapter that made a run's findings, which also masks their lines wherever the code is
-- shown. It outlives the plug-in, so the findings of a removed one can still be read. Until now
-- every plug-in was named like its adapter.
ALTER TABLE analyzer_runs ADD COLUMN adapter text;
UPDATE analyzer_runs SET adapter = plugin;
ALTER TABLE analyzer_runs ALTER COLUMN adapter SET NOT NULL;
