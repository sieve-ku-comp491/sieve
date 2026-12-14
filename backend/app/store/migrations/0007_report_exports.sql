-- A report is exported once per format. reports keeps the fields of its first export, which
-- makes it exported and locks its text, and report_exports has one row for each format.

CREATE TABLE report_exports (
    report_id uuid NOT NULL REFERENCES reports,
    format text NOT NULL,
    exported_text_id uuid NOT NULL,
    export_path text NOT NULL,
    exported_by text NOT NULL,
    exported_at timestamptz NOT NULL,
    PRIMARY KEY (report_id, format),
    FOREIGN KEY (report_id, exported_text_id) REFERENCES report_texts (report_id, id)
);

INSERT INTO report_exports (report_id, format, exported_text_id, export_path, exported_by,
                            exported_at)
SELECT id, format, exported_text_id, export_path, exported_by, exported_at
FROM reports
WHERE status = 'exported';

-- The same reasons as before, for one format. A report exported in another format is not
-- refused for that, and its findings, which are reported by then, count as approved.
DROP FUNCTION export_refusals(uuid);

CREATE FUNCTION export_refusals(p_report uuid, p_format text DEFAULT 'markdown')
RETURNS TABLE (reason text) LANGUAGE sql STABLE AS $$
  WITH r AS (SELECT * FROM reports WHERE id = p_report),
  latest_text AS (
    SELECT t.* FROM report_texts t JOIN r ON t.report_id = r.id ORDER BY t.version DESC LIMIT 1
  ),
  members AS (
    SELECT s.finding_id, s.state FROM finding_states s, r
    WHERE (r.finding_id IS NOT NULL AND s.finding_id = r.finding_id)
       OR (r.group_id IS NOT NULL AND s.group_id = r.group_id)
  )
  SELECT 'report is already exported as ' || p_format
    WHERE EXISTS (SELECT 1 FROM report_exports e WHERE e.report_id = p_report AND e.format = p_format)
  UNION ALL
  SELECT 'report has no text' WHERE NOT EXISTS (SELECT 1 FROM latest_text)
  UNION ALL
  SELECT 'current report text is not approved' FROM latest_text WHERE approved_at IS NULL
  UNION ALL
  SELECT 'finding ' || finding_id || ' is ' || state || ', not decided'
    FROM members WHERE state IN ('new', 'grouped', 'triaged', 'edited')
  UNION ALL
  SELECT 'no approved finding in the report'
    WHERE NOT EXISTS (SELECT 1 FROM members WHERE state IN ('approved', 'reported'))
$$;
