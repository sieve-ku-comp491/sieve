-- A triage run's model checks every item, and its second model, if it has one, decides only the
-- items the first leaves unsure (docs/evaluation.md, The two models). The columns were named
-- for a cheaper model asked first and a stronger one asked second. A run that stops at an error
-- other than its budget, such as a provider error, ends as failed, with the error.
ALTER TABLE triage_runs RENAME COLUMN cheap_model TO model;
ALTER TABLE triage_runs RENAME COLUMN strong_model TO second_model;
ALTER TABLE triage_runs ALTER COLUMN second_model DROP NOT NULL;

ALTER TABLE triage_runs DROP CONSTRAINT triage_runs_status_check;
ALTER TABLE triage_runs ADD CONSTRAINT triage_runs_status_check
    CHECK (status IN ('running', 'finished', 'stopped_at_budget', 'failed'));
ALTER TABLE triage_runs ADD COLUMN error text;
ALTER TABLE triage_runs ADD CONSTRAINT triage_runs_error_check
    CHECK ((status = 'failed') = (error IS NOT NULL));
