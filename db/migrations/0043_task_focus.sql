-- Per-task focus. "security" (default) keeps the existing pentest/coverage
-- behavior; "people_osint" switches the task to a people-OSINT goal workflow
-- (the db layer forces task_mode='goal' and turns coverage off for it).
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS task_focus TEXT NOT NULL DEFAULT 'security';

-- Named CHECK so it can be found/recreated idempotently, including on installs
-- where schema.sql already added the column and constraint.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'tasks'::regclass
          AND conname = 'tasks_task_focus_valid'
    ) THEN
        ALTER TABLE tasks ADD CONSTRAINT tasks_task_focus_valid
            CHECK (task_focus IN ('security', 'people_osint'));
    END IF;
END $$;