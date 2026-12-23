-- Why an account may scan a repository that it added by its link (requirement F2). The scope file
-- has such a reason for each of its repositories.
ALTER TABLE repositories ADD COLUMN reason text;
UPDATE repositories SET reason = 'added by its link on GitHub';
ALTER TABLE repositories ALTER COLUMN reason SET NOT NULL;
