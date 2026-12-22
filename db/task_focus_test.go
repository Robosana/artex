package db

import (
	"errors"
	"io/fs"
	"testing"
)

func TestNormalizeTaskFocus(t *testing.T) {
	valid := []struct{ in, want string }{
		{"", TaskFocusSecurity},
		{"security", TaskFocusSecurity},
		{" Security ", TaskFocusSecurity},
		{"SECURITY", TaskFocusSecurity},
		{"people_osint", TaskFocusPeopleOSINT},
		{" People_OSINT ", TaskFocusPeopleOSINT},
		{"PEOPLE_OSINT", TaskFocusPeopleOSINT},
	}
	for _, tt := range valid {
		got, err := NormalizeTaskFocus(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("NormalizeTaskFocus(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
		}
	}
	for _, in := range []string{"people", "osint", "people-osint", "security people", "0"} {
		if got, err := NormalizeTaskFocus(in); !errors.Is(err, ErrTaskFocusInvalid) || got != "" {
			t.Errorf("NormalizeTaskFocus(%q) = %q, %v; want empty, ErrTaskFocusInvalid", in, got, err)
		}
	}
}

func TestTaskFocusPersistence(t *testing.T) {
	d, err := Open(scratchDSN(t, "task_focus"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	plain, err := d.CreateTaskWithOptions("default focus", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if plain.TaskFocus != TaskFocusSecurity {
		t.Fatalf("default focus = %q, want %q", plain.TaskFocus, TaskFocusSecurity)
	}
	stored, err := d.GetTask(plain.ID)
	if err != nil || stored == nil {
		t.Fatalf("GetTask default: %+v, %v", stored, err)
	}
	if stored.TaskFocus != TaskFocusSecurity {
		t.Fatalf("stored default focus = %q, want %q", stored.TaskFocus, TaskFocusSecurity)
	}

	coverageOn := true
	osint, err := d.CreateTaskWithOptions("people osint", "find people", TaskCreateOptions{
		TaskFocus:           " PEOPLE_OSINT ",
		TaskMode:            TaskModeCoverage,
		CoverageProfile:     "web_api",
		CoverageRiskClasses: []string{"sqli"},
		CoverageEnabled:     &coverageOn,
	})
	if err != nil {
		t.Fatal(err)
	}
	if osint.TaskFocus != TaskFocusPeopleOSINT {
		t.Fatalf("focus = %q, want %q", osint.TaskFocus, TaskFocusPeopleOSINT)
	}
	if osint.TaskMode != TaskModeGoal || osint.CoverageProfile != "" || len(osint.CoverageRiskClasses) != 0 || osint.CoverageEnabled {
		t.Fatalf("people_osint did not force goal/no-coverage: mode=%q profile=%q classes=%v coverage=%v",
			osint.TaskMode, osint.CoverageProfile, osint.CoverageRiskClasses, osint.CoverageEnabled)
	}
	stored, err = d.GetTask(osint.ID)
	if err != nil || stored == nil {
		t.Fatalf("GetTask people_osint: %+v, %v", stored, err)
	}
	if stored.TaskFocus != TaskFocusPeopleOSINT || stored.TaskMode != TaskModeGoal ||
		stored.CoverageProfile != "" || len(stored.CoverageRiskClasses) != 0 || stored.CoverageEnabled {
		t.Fatalf("stored people_osint row = focus %q mode %q profile %q classes %v coverage %v",
			stored.TaskFocus, stored.TaskMode, stored.CoverageProfile, stored.CoverageRiskClasses, stored.CoverageEnabled)
	}
	var dbFocus, dbMode, dbProfile, dbClasses string
	var dbCoverage bool
	if err := d.QueryRow(`SELECT task_focus, task_mode, coverage_profile, coverage_risk_classes::text, coverage_enabled
		FROM tasks WHERE id=$1`, osint.ID).Scan(&dbFocus, &dbMode, &dbProfile, &dbClasses, &dbCoverage); err != nil {
		t.Fatal(err)
	}
	if dbFocus != TaskFocusPeopleOSINT || dbMode != TaskModeGoal || dbProfile != "" || dbClasses != "[]" || dbCoverage {
		t.Fatalf("raw people_osint row = focus %q mode %q profile %q classes %s coverage %v",
			dbFocus, dbMode, dbProfile, dbClasses, dbCoverage)
	}

	// Explicit security focus keeps the requested coverage configuration.
	sec, err := d.CreateTaskWithOptions("security focus", "goal", TaskCreateOptions{
		TaskFocus:       "security",
		TaskMode:        TaskModeCoverage,
		CoverageProfile: "web_api",
		CoverageEnabled: &coverageOn,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sec.TaskFocus != TaskFocusSecurity || sec.TaskMode != TaskModeCoverage ||
		sec.CoverageProfile != "web_api" || len(sec.CoverageRiskClasses) == 0 || !sec.CoverageEnabled {
		t.Fatalf("security focus altered coverage: focus=%q mode=%q profile=%q classes=%v coverage=%v",
			sec.TaskFocus, sec.TaskMode, sec.CoverageProfile, sec.CoverageRiskClasses, sec.CoverageEnabled)
	}

	if _, err := d.CreateTaskWithOptions("bad focus", "goal", TaskCreateOptions{TaskFocus: "nope"}); !errors.Is(err, ErrTaskFocusInvalid) {
		t.Fatalf("invalid focus error = %v, want ErrTaskFocusInvalid", err)
	}
	if _, err := d.Exec(`UPDATE tasks SET task_focus='bogus' WHERE id=$1`, plain.ID); err == nil {
		t.Fatal("CHECK constraint accepted an invalid task_focus")
	}
}

func TestTaskFocusMigrationIdempotent(t *testing.T) {
	d, err := Open(scratchDSN(t, "task_focus_migration"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	migration, err := fs.ReadFile(migrationsFS(), "0050_task_focus.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_task_focus_valid`); err != nil {
		t.Fatal(err)
	}
	for pass := 0; pass < 2; pass++ {
		if _, err := d.Exec(string(migration)); err != nil {
			t.Fatalf("migration pass %d: %v", pass, err)
		}
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM pg_constraint
		WHERE conrelid='tasks'::regclass AND conname='tasks_task_focus_valid'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("task_focus constraint count = %d, want 1", n)
	}
}
