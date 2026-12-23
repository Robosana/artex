import { createTaskSheetReducer, initialCreateTaskSheetState } from "./create-task-sheet.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialCreateTaskSheetState) => actions.reduce(createTaskSheetReducer, state);

test("defaults to goal mode with web_api profile, coverage enabled, and turbo enabled", () => {
  assert.equal(initialCreateTaskSheetState.form.taskFocus, "security");
  assert.equal(initialCreateTaskSheetState.form.taskMode, "goal");
  assert.equal(initialCreateTaskSheetState.form.coverageProfile, "web_api");
  assert.equal(initialCreateTaskSheetState.form.coverageEnabled, true);
  assert.equal(initialCreateTaskSheetState.form.turbo, true);
});

test("switching to coverage mode forces coverageEnabled on; disabling coverage resets mode to goal", () => {
  const s1 = reduce([
    { type: "formFieldChanged", patch: { coverageEnabled: false } },
    { type: "formFieldChanged", patch: { taskMode: "coverage", coverageProfile: "auth_access" } },
  ]);
  assert.equal(s1.form.taskMode, "coverage");
  assert.equal(s1.form.coverageEnabled, true);
  assert.equal(s1.form.coverageProfile, "auth_access");

  const s2 = reduce([{ type: "formFieldChanged", patch: { coverageEnabled: false } }], s1);
  assert.equal(s2.form.coverageEnabled, false);
  assert.equal(s2.form.taskMode, "goal");
});

test("people OSINT focus forces research-safe controls and clears scoped inputs", () => {
  const s = reduce([
    {
      type: "formFieldChanged",
      patch: {
        companyIDs: [7],
        interceptRules: [{ pattern: "example.com", action: "allow", enabled: true }],
        credentials: [{ domain: "example.com", username: "a", password: "b", note: "" }],
        taskMode: "coverage",
        coverageEnabled: true,
        targetGateMode: "on",
        turbo: true,
        seedFirstIntent: true,
      },
    },
    { type: "formFieldChanged", patch: { taskFocus: "people_osint" } },
  ]);
  assert.equal(s.form.taskFocus, "people_osint");
  assert.equal(s.form.taskMode, "goal");
  assert.equal(s.form.coverageEnabled, false);
  assert.equal(s.form.targetGateMode, "off");
  assert.equal(s.form.turbo, false);
  assert.equal(s.form.seedFirstIntent, false);
  assert.deepEqual(s.form.companyIDs, []);
  assert.deepEqual(s.form.interceptRules, []);
  assert.deepEqual(s.form.credentials, []);
});

test("returning to security restores the pre-OSINT security controls", () => {
  const configured = reduce([
    { type: "formFieldChanged", patch: { coverageEnabled: true, targetGateMode: "on", turbo: true } },
  ]);
  const osint = reduce([{ type: "formFieldChanged", patch: { taskFocus: "people_osint" } }], configured);
  assert.equal(osint.form.coverageEnabled, false);
  assert.equal(osint.form.targetGateMode, "off");
  assert.equal(osint.form.turbo, false);

  const security = reduce([{ type: "formFieldChanged", patch: { taskFocus: "security" } }], osint);
  assert.equal(security.form.taskFocus, "security");
  assert.equal(security.form.coverageEnabled, true);
  assert.equal(security.form.targetGateMode, "on");
  assert.equal(security.form.turbo, true);
});

test("returning to security without a snapshot restores the documented security defaults", () => {
  const osint = {
    ...initialCreateTaskSheetState,
    form: {
      ...initialCreateTaskSheetState.form,
      taskFocus: "people_osint",
      coverageEnabled: false,
      targetGateMode: "off",
      turbo: false,
    },
  };
  const security = reduce([{ type: "formFieldChanged", patch: { taskFocus: "security" } }], osint);
  assert.equal(security.form.coverageEnabled, true);
  assert.equal(security.form.targetGateMode, "auto");
  assert.equal(security.form.turbo, true);
});

test("taskCreated resets taskMode, coverageProfile, and turbo to defaults", () => {
  const s = reduce([
    { type: "openChanged", open: true },
    { type: "formFieldChanged", patch: { taskMode: "coverage", coverageProfile: "recon_surface", turbo: false } },
    { type: "taskCreated" },
  ]);
  assert.equal(s.open, false);
  assert.equal(s.form.taskFocus, "security");
  assert.equal(s.form.taskMode, "goal");
  assert.equal(s.form.coverageProfile, "web_api");
  assert.equal(s.form.turbo, true);
});

test("android_apk coverage profile can be selected and resets on taskCreated", () => {
  const selected = reduce([
    { type: "formFieldChanged", patch: { taskMode: "coverage", coverageProfile: "android_apk" } },
  ]);
  assert.equal(selected.form.taskMode, "coverage");
  assert.equal(selected.form.coverageProfile, "android_apk");
  assert.equal(selected.form.coverageEnabled, true);

  const reset = reduce([{ type: "taskCreated" }], selected);
  assert.equal(reset.form.coverageProfile, "web_api");
});
