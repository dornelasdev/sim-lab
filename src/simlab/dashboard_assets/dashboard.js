"use strict";

const get = (id) => document.getElementById(id);
const eventNames = {
  4104: "PowerShell script block",
  4624: "Successful logon",
  4625: "Failed logon",
  4688: "Process creation",
  4768: "Kerberos TGT request",
  4769: "Kerberos service ticket request",
  4771: "Kerberos pre-authentication failure",
  4776: "Credential validation",
  5140: "Network share accessed",
  "firewall-flow": "Firewall flow",
  "linux-journal": "Linux journal",
};
const scopeButtons = { all: "all-events", match: "match-events" };
let catalog = [];
let active = null;
let activeKey = "";
let matchIndex = 0;
let eventId = null;
let scope = "all";
let shortlistOnly = false;
let shortlist = new Set();
let requestNumber = 0;
let filterRequest = 0;
let filteredIds = null;
let savedId = null;
let savedDraft = "";
let saving = false;
let preparation = null;
let preparationTimer = null;

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function key(item) {
  return `${item.case_id}/${item.evaluation_id}`;
}

function clock(timestamp) {
  return new Date(timestamp).toISOString().slice(11, 23);
}

function utc(timestamp) {
  return `${new Date(timestamp).toISOString().slice(0, 10)} ${clock(timestamp)} UTC`;
}

function time(timestamp, text) {
  const node = element("time", text);
  node.dateTime = timestamp;
  return node;
}

async function read(path, options) {
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Could not read the saved investigation.");
  return data;
}

function post(path, data) {
  return read(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
}

function investigationUrl(suffix = "") {
  return `/api/investigations/${activeKey}${suffix}`;
}

function status(id, message, tone = "") {
  const node = get(id);
  node.textContent = message;
  node.hidden = !message;
  node.dataset.tone = tone;
}

function showNotice(title, explanation, { error = false } = {}) {
  get("investigation").hidden = true;
  const notice = get("notice");
  notice.hidden = false;
  notice.classList.toggle("error-state", error);
  notice.replaceChildren(element("h1", title));
  if (explanation) notice.append(element("p", explanation));
}

function updateCaseSelection() {
  for (const button of get("case-list").querySelectorAll("button")) {
    button.setAttribute("aria-pressed", String(button.dataset.key === activeKey));
  }
}

function renderCatalog() {
  get("case-list").replaceChildren(...catalog.map((item) => {
    const row = element("li");
    const button = element("button", undefined, "case-button");
    button.type = "button";
    button.dataset.key = key(item);
    button.append(element("strong", item.title));
    if (item.detected_at) {
      const label = utc(item.detected_at).replace(/\.\d{3}/, "");
      button.append(time(item.detected_at, label));
    }
    button.addEventListener("click", () => openInvestigation(item));
    row.append(button);
    return row;
  }));
  updateCaseSelection();
}

async function refresh() {
  const requested = ++requestNumber;
  get("refresh").disabled = true;
  try {
    const result = await read("/api/investigations");
    if (requested !== requestNumber) return;
    catalog = result.investigations;
    const skipped = result.skipped
      ? `${result.skipped} saved ${result.skipped === 1 ? "run was" : "runs were"} skipped after verification.`
      : "";
    status("catalog-status", skipped, "warning");
    renderCatalog();
    const current = catalog.find((item) => key(item) === activeKey) || catalog[0];
    if (current && !active) {
      await openInvestigation(current);
    } else if (!active) {
      active = null;
      activeKey = "";
      get("breadcrumb").textContent = "Saved cases";
      showNotice("No verified investigations", "Choose Prepare investigation to collect your first Wazuh results.");
    }
  } catch (error) {
    if (requested !== requestNumber) return;
    if (active) status("catalog-status", error.message, "error");
    else showNotice("Could not load investigations", error.message, { error: true });
  } finally {
    get("refresh").disabled = false;
  }
}

async function openInvestigation(item) {
  const selectedKey = key(item);
  if (activeKey === selectedKey && active) {
    requestNumber += 1;
    return true;
  }
  if (saving || !confirmDiscard()) return false;
  const before = active && draftKey();
  const requested = ++requestNumber;
  if (!active) showNotice("Loading investigation");
  try {
    const url = `/api/investigations/${selectedKey}`;
    const [data, restored] = await Promise.all([
      read(url),
      read(`${url}/assessment`).catch((error) => ({ error: error.message })),
    ]);
    if (requested !== requestNumber || saving) return false;
    if (active && before !== draftKey() && !confirmDiscard()) return false;
    activeKey = selectedKey;
    active = data;
    updateCaseSelection();
    get("breadcrumb").textContent = item.title;
    matchIndex = 0;
    eventId = selectedMatch()?.triggering_event_id ?? active.evidence[0]?.id;
    scope = "all";
    shortlistOnly = false;
    resetFilters();
    renderAssessmentForm(restored);
    renderInvestigation();
    return true;
  } catch (error) {
    if (requested === requestNumber) {
      if (active) {
        status("catalog-status", `Could not open investigation. ${error.message}`, "error");
      } else {
        showNotice("Could not open investigation", error.message, { error: true });
      }
    }
  }
  return false;
}

function selectedMatch() {
  return active.alerts[matchIndex];
}

function renderInvestigation() {
  get("case-title").textContent = active.title;
  get("exercise-label").textContent = active.exercise_label;
  const day = new Date(active.evidence[0].occurred_at).toISOString().slice(0, 10);
  const sources = ["Windows"];
  if (active.has_linux_evidence) sources.push("Linux");
  if (active.has_firewall_evidence) sources.push("firewall");
  get("case-subtitle").textContent = `${active.environment} · ${day} · Simulated ${sources.join(" / ")} telemetry`;
  get("wazuh-version").textContent = `Wazuh ${active.manager_version}`;
  get("match-summary").textContent = `${active.match_count} independent ${active.match_count === 1 ? "match" : "matches"} · ${active.evaluated_count} events evaluated`;
  get("limitations").replaceChildren(
    element("li", "Detection time reflects Wazuh processing time. Evidence time comes from the exercise timeline."),
    ...active.limitations.map((limitation) => element("li", limitation)),
  );
  get("analyst-brief").textContent = active.context;
  get("event-notes").textContent = active.event_notes;
  const eventOptions = [...new Set(active.evidence.map((event) => event.event_id))].sort((a, b) => String(a).localeCompare(String(b)));
  get("filter-event-id").replaceChildren(
    option("", "All event types"),
    ...eventOptions.map((id) => option(id, typeof id === "string" ? eventNames[id] : `${id} · ${eventNames[id] || "Windows event"}`)),
  );

  get("match-list").replaceChildren(...active.alerts.map((alert, index) => {
    const button = element("button", undefined, "match-button");
    button.type = "button";
    button.append(element("span", `Rule ${alert.rule_id}`, "mono"), element("span", `Level ${alert.level}`, "level"));
    button.addEventListener("click", () => {
      matchIndex = index;
      if (!shortlistOnly || scope === "match") eventId = alert.triggering_event_id;
      renderMatch();
      renderTimeline();
      revealSelectedEvent();
    });
    return button;
  }));
  get("match-events").disabled = !selectedMatch();
  renderMatch();
  renderTimeline();
  get("notice").hidden = true;
  get("investigation").hidden = false;
  revealSelectedEvent();
}

function renderMatch() {
  [...get("match-list").children].forEach((button, index) => {
    button.setAttribute("aria-pressed", String(index === matchIndex));
  });
  const alert = selectedMatch();
  get("pivot-source").disabled = !alert?.source_ip;
  get("pivot-earlier").disabled = !alert?.has_earlier_activity;
  const pivotButton = get("pivot-success");
  pivotButton.textContent = eventPivot() === 4104 ? "Script blocks" : "Successful logons";
  pivotButton.disabled = !active.evidence.some((event) => event.event_id === eventPivot());
  const panel = get("match-detail");
  if (!alert) {
    panel.replaceChildren(element("p", "No rule-test matches in this evaluation.", "muted"));
    return;
  }
  const detection = element("p", "Detected ", "muted small");
  detection.append(time(alert.detected_at, utc(alert.detected_at)));
  const coverage = element("p", `Evidence window ${clock(alert.evidence_started_at)}–${clock(alert.evidence_ended_at)} UTC`, "muted small");
  if (alert.mitre_attack_ids.length) coverage.append(` · ${alert.mitre_attack_ids.join(", ")}`);
  panel.replaceChildren(element("h3", alert.description), detection, coverage);
}

function renderTimeline() {
  const terms = get("event-search").value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const supporting = new Set(selectedMatch()?.supporting_event_ids || []);
  const events = active.evidence.filter((event) => {
    if (filteredIds && !filteredIds.has(event.id)) return false;
    if (scope === "match" && !supporting.has(event.id)) return false;
    if (shortlistOnly && !shortlist.has(event.id)) return false;
    const haystack = [
      event.account, event.host, event.event_id, event.source_ip, utc(event.occurred_at),
      eventNames[event.event_id], event.fields.DestinationIp, event.fields.Action,
      event.fields.ShareName, event.fields.TargetLogonId, event.fields.SubjectLogonId,
      event.fields.Unit, event.fields.Identifier, event.fields.Activity,
    ]
      .join(" ").toLowerCase();
    return terms.every((term) => haystack.includes(term));
  });
  for (const [value, id] of Object.entries(scopeButtons)) {
    get(id).setAttribute("aria-pressed", String(scope === value));
  }
  get("shortlisted-events").textContent = `Shortlist (${shortlist.size})`;
  get("shortlisted-events").setAttribute("aria-pressed", String(shortlistOnly));
  get("evidence-count").textContent = `${events.length} of ${active.evidence.length} events shown`;
  if (!events.some((event) => event.id === eventId)) eventId = events[0]?.id;
  const table = get("event-rows");
  table.replaceChildren(...events.map((event) => {
    const row = element("tr");
    row.dataset.id = event.id;
    const select = element("button", clock(event.occurred_at), "event-button mono");
    select.type = "button";
    const shortlisted = shortlist.has(event.id);
    const label = `${clock(event.occurred_at)} UTC, event ${event.event_id}, ${event.host}`;
    select.setAttribute("aria-label", shortlisted ? `${label}, shortlisted` : label);
    if (shortlisted) {
      const marker = element("span", "★", "shortlist-marker");
      marker.setAttribute("aria-hidden", "true");
      select.append(marker);
    }
    const cell = element("td");
    cell.append(select);
    const isSupporting = supporting.has(event.id);
    row.append(
      cell,
      element("td", event.event_id, "mono"),
      element("td", event.host.split(".")[0].toUpperCase(), "mono"),
      element("td", event.account || "—"),
      element("td", isSupporting ? "Match" : event.evaluated ? "Evaluated" : "Context", isSupporting ? "scope match" : "scope"),
    );
    row.addEventListener("click", () => {
      eventId = event.id;
      updateEventSelection();
    });
    return row;
  }));
  if (!events.length) {
    const row = element("tr");
    let message = "No events match these filters.";
    if (shortlistOnly) {
      message = shortlist.size
        ? "No shortlisted events match these filters."
        : "Turn off the shortlist filter and select an event to add it.";
    }
    const cell = element("td", message, "no-event");
    cell.colSpan = 5;
    row.append(cell);
    table.append(row);
  }
  updateEventSelection();
}

function toggleShortlist() {
  if (!eventId || saving) return;
  const hadFocus = document.activeElement === get("shortlist-event");
  if (!shortlist.delete(eventId)) shortlist.add(eventId);
  updateAssessmentState();
  renderTimeline();
  revealSelectedEvent();
  if (!eventId && hadFocus) get("shortlisted-events").focus();
}

function updateEventSelection() {
  for (const row of get("event-rows").querySelectorAll("tr[data-id]")) {
    const selected = row.dataset.id === eventId;
    row.classList.toggle("selected", selected);
    row.querySelector("button").setAttribute("aria-pressed", String(selected));
  }
  renderEvent(active.evidence.find((event) => event.id === eventId));
}

function revealSelectedEvent() {
  const row = get("event-rows").querySelector("tr.selected");
  if (!row) return;
  const viewport = get("timeline-scroll");
  const area = viewport.getBoundingClientRect();
  const selected = row.getBoundingClientRect();
  const headerHeight = viewport.querySelector("thead").offsetHeight;
  if (selected.bottom > area.bottom) viewport.scrollTop += selected.bottom - area.bottom;
  if (selected.top < area.top + headerHeight) viewport.scrollTop += selected.top - area.top - headerHeight;
}

function definitionTerm(label, value, origin) {
  const row = element("div");
  const content = element("dd", value, "mono");
  if (origin) content.append(element("span", origin, "origin"));
  row.append(element("dt", label), content);
  return row;
}

function renderEvent(event) {
  const panel = get("event-detail");
  const action = get("shortlist-event");
  action.hidden = !event;
  action.disabled = saving;
  get("inspector-actions").hidden = !event;
  status("copy-status", "");
  if (!event) {
    delete panel.dataset.eventId;
    panel.replaceChildren(element("p", "Choose a visible event to inspect its details.", "muted"));
    return;
  }
  action.textContent = shortlist.has(event.id) ? "Remove from shortlist" : "Add to shortlist";
  const info = element("dl");
  info.append(
    definitionTerm("Host", event.host),
    definitionTerm("Account", event.account || "Unavailable in record"),
    definitionTerm("Source IP", event.source_ip || "Unavailable", event.source_ip_derived ? "Derived from inventory" : undefined),
    definitionTerm("Record ID", event.record_id),
    definitionTerm("Evidence scope", event.evaluated ? "Wazuh evaluated" : "Context only"),
  );
  if ([4104, 4688, "linux-journal"].includes(event.event_id)) {
    info.append(definitionTerm("Channel", event.channel));
  }
  if (event.event_id === "linux-journal") {
    info.append(
      definitionTerm("Unit", event.fields.Unit),
      definitionTerm("Message", event.fields.Message),
    );
    if (event.fields.SourcePort !== undefined) {
      info.append(definitionTerm("Source port", event.fields.SourcePort));
    }
  }
  if (event.event_id === "firewall-flow") {
    info.append(
      definitionTerm("Destination", `${event.fields.DestinationIp}:${event.fields.DestinationPort}`),
      definitionTerm("Firewall action", event.fields.Action),
    );
  }
  if (event.event_id === 4104) {
    info.append(definitionTerm("System process ID", event.system_process_id, "Synthetic"));
  }
  const details = element("details");
  details.open = panel.dataset.eventId === event.id && Boolean(panel.querySelector("details")?.open);
  panel.dataset.eventId = event.id;
  const fields = element("dl");
  const origins = ["documented", "derived", "synthetic", "unavailable"];
  for (const [name, value] of Object.entries(event.fields)) {
    const origin = origins.find((category) => event.provenance[category].includes(`event_data.${name}`));
    const label = origin && (origin[0].toUpperCase() + origin.slice(1));
    fields.append(definitionTerm(name, String(value ?? "Unavailable"), label));
  }
  fields.append(definitionTerm("Evidence reference", event.id));
  details.append(element("summary", "Event fields and provenance"), fields);
  const stamp = element("p", undefined, "muted small");
  stamp.append(time(event.occurred_at, utc(event.occurred_at)));
  const title = element("h3", eventNames[event.event_id] || "Windows security event");
  title.classList.toggle("success-text", event.event_id === 4624);
  panel.replaceChildren(
    element("div", `Event ${event.event_id}`, "event-code"),
    title, stamp, info, details,
  );
}

function option(value, text) {
  const entry = element("option", text);
  entry.value = value;
  return entry;
}

function resetFilters() {
  filterRequest += 1;
  filteredIds = null;
  get("event-search").value = "";
  get("evidence-filters").reset();
  status("filter-status", "");
}

async function applyFilters() {
  const requested = ++filterRequest;
  const criteria = new URLSearchParams(new FormData(get("evidence-filters")));
  try {
    const result = await read(investigationUrl(`/evidence?${criteria}`));
    if (requested !== filterRequest) return;
    filteredIds = new Set(result.event_ids);
    status(
      "filter-status",
      result.outside_coverage ? "Part of the requested time range is outside the supplied evidence." : "Advanced filters applied.",
      result.outside_coverage ? "warning" : "",
    );
    renderTimeline();
    revealSelectedEvent();
  } catch (error) {
    if (requested === filterRequest) status("filter-status", error.message, "error");
  }
}

function pivot(field, value) {
  resetFilters();
  scope = "all";
  shortlistOnly = false;
  get("evidence-filters").elements.namedItem(field).value = value;
  get("advanced-filters").open = true;
  get("evidence").scrollIntoView();
  get("event-search").focus({ preventScroll: true });
  applyFilters();
}

function eventPivot() {
  return ["powershell-triage", "corp-powershell"].includes(active.exercise_id) ? 4104 : 4624;
}

function renderAssessmentForm(restored) {
  get("disposition").replaceChildren(
    option("", "Choose a disposition"),
    ...Object.entries(active.disposition_labels).map(([value, label]) => option(value, label)),
  );
  get("assessment-notes").replaceChildren(
    ...Object.entries(active.note_labels).map(([name, label]) => {
      const wrapper = element("label", label);
      const input = element("textarea");
      input.name = name;
      input.rows = 3;
      input.maxLength = 12000;
      input.required = true;
      wrapper.append(input);
      return wrapper;
    }),
  );
  restoreDraft(restored.assessment);
  status("assessment-status", restored.error || "", "error");
}

function draft() {
  const form = get("assessment-form").elements;
  const names = ["disposition", ...Object.keys(active.note_labels)];
  return {
    notes: Object.fromEntries(names.map((name) => [name, form.namedItem(name).value.trim()])),
    selected_event_ids: [...shortlist].sort(),
  };
}

function draftKey() {
  return JSON.stringify(draft());
}

function restoreDraft(snapshot) {
  savedId = snapshot?.assessment_id ?? null;
  shortlist = new Set(snapshot?.selected_event_ids ?? []);
  const form = get("assessment-form").elements;
  for (const name of ["disposition", ...Object.keys(active.note_labels)]) {
    form.namedItem(name).value = snapshot?.[name] ?? "";
  }
  savedDraft = draftKey();
  updateAssessmentState();
}

function preventUnload(event) {
  event.preventDefault();
  event.returnValue = true;
}

function confirmDiscard() {
  return !active || draftKey() === savedDraft
    || window.confirm("Discard unsaved assessment notes and evidence selections?");
}

function updateAssessmentState() {
  const dirty = draftKey() !== savedDraft;
  get("assessment-state").textContent = saving ? "Saving…" : dirty ? "Unsaved changes" : savedId ? "Saved" : "New draft";
  get("assessment-evidence").textContent = `${shortlist.size} evidence ${shortlist.size === 1 ? "event" : "events"} selected. Select at least one to save.`;
  get("save-assessment").disabled = saving || !dirty;
  get("view-report").disabled = !savedId;
  if (dirty || saving) window.addEventListener("beforeunload", preventUnload);
  else window.removeEventListener("beforeunload", preventUnload);
}

async function saveDraft(event) {
  event.preventDefault();
  if (saving || draftKey() === savedDraft) return;
  if (!shortlist.size) {
    status("assessment-status", "Add at least one event to the shortlist before saving.", "error");
    return;
  }
  const state = draft();
  saving = true;
  const form = get("assessment-form").elements;
  const fields = ["disposition", ...Object.keys(active.note_labels)].map((name) => form.namedItem(name));
  for (const field of fields) field.disabled = true;
  get("shortlist-event").disabled = true;
  get("load-assessment").disabled = true;
  updateAssessmentState();
  status("assessment-status", "");
  try {
    const { assessment } = await post(investigationUrl("/assessment"), { ...state, base_id: savedId });
    restoreDraft(assessment);
    status("assessment-status", `Saved ${utc(assessment.created_at)}.`, "success");
  } catch (error) {
    status("assessment-status", error.message, "error");
  } finally {
    saving = false;
    for (const field of fields) field.disabled = false;
    get("shortlist-event").disabled = false;
    get("load-assessment").disabled = false;
    updateAssessmentState();
  }
}

async function reloadAssessment() {
  if (saving || !confirmDiscard()) return;
  const evaluation = activeKey;
  const before = draftKey();
  try {
    const { assessment } = await read(investigationUrl("/assessment"));
    if (activeKey !== evaluation || saving) return;
    if (before !== draftKey() && !confirmDiscard()) return;
    restoreDraft(assessment);
    renderTimeline();
    status("assessment-status", assessment ? "Saved assessment loaded." : "No saved assessment.", assessment ? "success" : "");
  } catch (error) {
    if (activeKey === evaluation) status("assessment-status", error.message, "error");
  }
}

async function viewReport() {
  const evaluation = activeKey;
  const id = savedId;
  try {
    const { markdown } = await read(investigationUrl(`/report/${id}`));
    if (activeKey !== evaluation || savedId !== id) return;
    get("report-text").textContent = markdown;
    if (!get("report-dialog").open) get("report-dialog").showModal();
  } catch (error) {
    if (activeKey === evaluation) status("assessment-status", error.message, "error");
  }
}

async function copyReference() {
  const reference = eventId;
  if (!reference) return;
  try {
    await navigator.clipboard.writeText(reference);
    if (reference === eventId) status("copy-status", "Evidence reference copied.", "success");
  } catch {
    if (reference !== eventId) return;
    get("event-detail").querySelector("details").open = true;
    status("copy-status", "Copy the evidence reference from the expanded fields.", "warning");
  }
}

function showPreparation(result) {
  preparation = result;
  const running = result.state === "running";
  const ready = result.state === "ready";
  const exercise = get("preparation-exercise");
  if (result.exercises) {
    const selection = exercise.value || Object.keys(result.exercises)[0];
    exercise.replaceChildren(
      ...Object.entries(result.exercises).map(([id, label]) => option(id, label)),
    );
    if (selection in result.exercises) exercise.value = selection;
  }
  exercise.disabled = running;
  get("start-preparation").disabled = running || !exercise.value;
  get("start-preparation").textContent = ready ? "Prepare another case" : result.state === "failed" ? "Retry preparation" : "Prepare case";
  get("open-prepared").hidden = !ready;
  const message = running ? "Preparing evidence and collecting Wazuh rule-test results…"
    : ready ? `${result.investigation.title} is ready.`
    : result.state === "failed" ? `Preparation failed. ${result.error}` : "";
  status("preparation-status", message, ready ? "success" : result.state === "failed" ? "error" : "");
  clearTimeout(preparationTimer);
  if (running && get("preparation-dialog").open) {
    preparationTimer = setTimeout(loadPreparation, 650);
  }
}

async function loadPreparation() {
  try {
    showPreparation(await read("/api/preparation"));
  } catch (error) {
    status("preparation-status", error.message, "error");
  }
}

async function startPreparation() {
  get("start-preparation").disabled = true;
  try {
    showPreparation(await post("/api/preparation", {
      exercise: get("preparation-exercise").value,
    }));
  } catch (error) {
    await loadPreparation();
    if (preparation?.state !== "running") {
      get("start-preparation").disabled = !get("preparation-exercise").value;
    }
    status("preparation-status", error.message, "error");
  }
}

get("refresh").addEventListener("click", refresh);
get("event-search").addEventListener("input", renderTimeline);
get("shortlist-event").addEventListener("click", toggleShortlist);
get("shortlisted-events").addEventListener("click", () => {
  shortlistOnly = !shortlistOnly;
  renderTimeline();
  revealSelectedEvent();
});
get("evidence-filters").addEventListener("submit", (event) => {
  event.preventDefault();
  applyFilters();
});
get("clear-filters").addEventListener("click", () => {
  resetFilters();
  scope = "all";
  shortlistOnly = false;
  renderTimeline();
});
get("pivot-source").addEventListener("click", () => pivot("source_ip", selectedMatch().source_ip));
get("pivot-earlier").addEventListener("click", () => pivot("to", selectedMatch().earlier_through));
get("pivot-success").addEventListener("click", () => pivot("event_id", String(eventPivot())));
get("assessment-form").addEventListener("input", updateAssessmentState);
get("assessment-form").addEventListener("submit", saveDraft);
get("load-assessment").addEventListener("click", reloadAssessment);
get("view-report").addEventListener("click", viewReport);
get("copy-reference").addEventListener("click", copyReference);
get("open-preparation").addEventListener("click", () => {
  get("preparation-dialog").showModal();
  loadPreparation();
});
get("preparation-dialog").addEventListener("close", () => clearTimeout(preparationTimer));
get("start-preparation").addEventListener("click", startPreparation);
get("open-prepared").addEventListener("click", async () => {
  if (await openInvestigation(preparation.investigation)) {
    get("preparation-dialog").close();
    await refresh();
  }
});
for (const [value, id] of Object.entries(scopeButtons)) {
  get(id).addEventListener("click", () => {
    scope = value;
    renderTimeline();
    revealSelectedEvent();
  });
}
refresh();
