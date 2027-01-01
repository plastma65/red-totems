// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tuan Anh Tran
// Everything that a model or a target wrote reaches the page through `textContent` or a text node, never as markup.
"use strict";

const secret = keepSecret();
const page = document.getElementById("page"), said = document.getElementById("said");
let state = null, settings = { language: "en", theme: "light" }, timer = 0, visit = 0;

function keepSecret() {
  const given = location.hash.slice(1);
  if (given && !given.startsWith("/")) {
    sessionStorage.setItem("secret", given);
    history.replaceState(null, "", "/#/home"); // so that it stays out of the address bar and of a screenshot
  }
  return sessionStorage.getItem("secret") || "";
}

// --- small helpers ---------------------------------------------------------------------------------

function t(key, values = {}) {
  return TEXTS[settings.language][key].replace(/\{(\w+)\}/g, (_, name) => String(values[name] ?? ""));
}
const known = (prefix, reason, other) => (`${prefix}_${reason}` in TEXTS.en ? t(`${prefix}_${reason}`) : t(other, { reason }));

function el(name, properties = {}, ...children) {
  const made = document.createElement(name);
  for (const [key, value] of Object.entries(properties)) {
    if (key.startsWith("on")) made.addEventListener(key.slice(2), value);
    else if (key in made && key !== "list") made[key] = value;
    else made.setAttribute(key, value);
  }
  made.append(...children.flat().filter((child) => child !== null && child !== undefined && child !== ""));
  return made;
}

async function call(name, given = {}) {
  let answer;
  try {
    answer = await fetch(`/api/${name}`, {
      method: "POST", headers: { "Content-Type": "application/json", "X-Red-Totems": secret }, body: JSON.stringify(given) });
  } catch {
    throw { reason: "closed", detail: "" };
  }
  const content = await answer.json();
  if (!answer.ok) throw content;
  return content;
}

function explain(problem) {
  if (!problem || !problem.reason) return String(problem);
  if (problem.reason === "closed") return t("closed");
  const own = `error_${problem.reason}`;
  if (own in TEXTS.en) return t(own);
  return problem.detail ? `${problem.detail} (${problem.reason})` : problem.reason;
}

let quiet = 0;
function say(text) {
  said.textContent = text;
  clearTimeout(quiet);
  quiet = setTimeout(() => said.replaceChildren(), 9000);
}

/** Do this, with the button off for as long as it takes. */
async function act(button, work) {
  button.disabled = true;
  try {
    await work();
  } catch (problem) {
    say(explain(problem));
  } finally {
    button.disabled = false;
  }
}

function button(label, work, second = false) {
  const made = el("button", { type: "button", className: second ? "do second" : "do", onclick: () => act(made, work) }, label);
  return made;
}

const go = (place) => { if (location.hash === `#${place}`) show(); else location.hash = place; };
const link = (place, label) => el("a", { href: `#${place}` }, label);
const date = (value) => new Date(value).toLocaleDateString(settings.language === "vi" ? "vi-VN" : "en-GB", { day: "numeric", month: "long", year: "numeric" });
const moment = (value) => new Date(value).toLocaleString(settings.language === "vi" ? "vi-VN" : "en-GB", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
const full = (value) => new Date(value).toLocaleString(settings.language === "vi" ? "vi-VN" : "en-GB", { dateStyle: "long", timeStyle: "short" });
const place = (kind, run) => `/${kind}/${encodeURIComponent(run)}`;

let fields = 0;
function field(label, input, about) {
  input.id = `field-${++fields}`;
  const note = about ? el("div", { className: "quiet", id: `${input.id}-about` }, about) : null;
  if (note) input.setAttribute("aria-describedby", note.id);
  return el("div", { className: "field" }, el("label", { htmlFor: input.id }, label), note, input);
}
const box = (value = "", more = {}) => el("input", { type: "text", value, autocomplete: "off", spellcheck: false, ...more });
const secretBox = (more = {}) => el("input", { type: "password", autocomplete: "off", ...more });
const number = (value, min, max, step = 1) => el("input", { type: "number", value, min, max, step, required: true });
const choice = (values, chosen) => el("select", {}, values.map(([value, label]) => el("option", { value, selected: value === chosen }, label)));

function form(work, ...children) {
  const made = el("form", { onsubmit: (event) => { event.preventDefault(); act(made.querySelector("[type=submit]"), work); } }, ...children);
  return made;
}
const submit = (label) => el("button", { type: "submit", className: "do" }, label);

// --- the frame -------------------------------------------------------------------------------------

function frame(current) {
  const entry = (where, label) => el("a", { href: `#/${where}`, ...(current === where ? { "aria-current": "page" } : {}) }, t(label));
  const other = settings.language === "en" ? "vi" : "en", shade = settings.theme === "light" ? "dark" : "light";
  document.getElementById("top").replaceChildren(el("div", { className: "bar" },
    el("span", { className: "brand" }, "red-totems"),
    el("nav", {}, entry("home", "home"), entry("agreements", "agreements"), entry("test", "test")),
    el("div", { className: "choices" },
      el("button", { type: "button", lang: other, onclick: () => choose({ language: other }) }, t("to_vi")),
      el("button", { type: "button", onclick: () => choose({ theme: shade }) }, t(`to_${shade}`)))));
}

async function choose(changed) {
  said.replaceChildren(); // it was said in the language chosen before
  settings = { ...settings, ...changed };
  dress();
  try { await call("settings", settings); } catch (problem) { say(explain(problem)); }
  show(true);
}

function dress() {
  document.documentElement.lang = settings.language;
  document.documentElement.dataset.theme = settings.theme;
}

const screens = { home, agreements, new: newAgreement, sign: signOne, test: testForm, run: watch, check: checkForm, report: reportPage };

async function show(same = false) {
  clearTimeout(timer);
  const mine = ++visit, [name, given] = location.hash.replace(/^#\//, "").split("/");
  const screen = screens[name] || home;
  try {
    state = await call("state");
    if (mine !== visit) return;
    settings = state.settings;
    dress();
    frame({ new: "agreements", sign: "agreements" }[name] || (name in screens ? name : "home"));
    const content = await screen(given ? decodeURIComponent(given) : "", mine);
    if (mine !== visit) return;
    page.replaceChildren(...content);
    if (!same) { page.focus({ preventScroll: true }); scrollTo(0, 0); }
  } catch (problem) {
    if (mine !== visit) return;
    page.replaceChildren(el("h1", {}, "red-totems"), el("p", { className: "problem" }, explain(problem)));
  }
}

/** Again in a moment, unless another screen was opened by then. */
const later = (mine, work, wait) => { timer = setTimeout(() => { if (mine === visit) work(); }, wait); };

// --- home ------------------------------------------------------------------------------------------

const STONES = [
  ["M42 34 L88 8 L134 34 L146 120 L30 120 Z", "M74 58 a14 14 0 1 1 28 0 q0 8 -7 12 l5 28 h-24 l5 -28 q-7 -4 -7 -12 Z"], // keyhole: the signature
  ["M22 8 L154 8 L144 120 L32 120 Z", "M48 64 Q88 28 128 64 Q88 100 48 64 Z M88 63 v2"], // eye: the test is watched
  ["M34 8 L142 8 L158 120 L18 120 Z", "M56 66 L78 88 L120 42"], // mark: the findings are checked
];
function stone(index) {
  const make = (name, attributes) => {
    const made = document.createElementNS("http://www.w3.org/2000/svg", name);
    for (const [key, value] of Object.entries(attributes)) made.setAttribute(key, value);
    return made;
  };
  const drawing = make("svg", { viewBox: "0 0 176 128", "aria-hidden": "true" });
  drawing.append(make("path", { class: "stone", d: STONES[index][0] }), make("path", { class: "sign", d: STONES[index][1] }));
  return drawing;
}

const lastRun = (kind) => state.runs.find((run) => run.kind === kind && !run.going && !run.seal);
const going = () => (state.job.run && !state.job.over ? state.job.run : "");

function home(_, mine) {
  const ready = state.agreements.find((one) => !one.problem);
  const test = lastRun("test"), check = lastRun("check");
  const checked = check && (!test || check.source === test.name || check.started > test.started) ? check : null;
  const steps = [
    { name: "agree", done: ready, said: () => t("step_agree_done", { id: ready.id, until: date(ready.terms.until) }), label: "new_agreement", to: "/new" },
    { name: "test", done: test, said: () => t("step_test_done", { n: test.findings }), label: "start_test", to: "/test" },
    { name: "check", done: checked && checked.counts, said: () => t("step_check_done", { confirmed: checked.counts.confirmed, all: total(checked.counts) }),
      label: checked ? "open_report" : "check_findings", to: checked ? place("report", checked.name) : test && test.findings ? place("check", test.name) : "" },
  ];
  const next = steps.findIndex((step) => !step.done);
  const totem = el("ol", { className: "totem" }, steps.map((step, index) => {
    const now = index === next || (next < 0 && index === 2);
    const running = going() && (state.job.kind === step.name);
    return el("li", { className: step.done ? "done" : index === next ? "next" : "" }, stone(index),
      el("div", {}, el("h2", {}, t(`step_${step.name}`)), el("p", {}, step.done ? step.said() : t(`step_${step.name}_about`))),
      running ? button(t("watch"), () => go(place("run", going())))
        : step.to && (now || step.done) ? button(t(step.label), () => go(step.to), !now) : "");
  }));
  if (state.job.kind && !state.job.over && !state.job.run) later(mine, () => show(true), 1500);
  return [el("h1", {}, t("home_title")), el("p", {}, t("home_about")), totem, labStrip(mine), ...runTable(),
    el("p", { className: "quiet small" }, t("folder", { folder: state.folder }))];
}
const total = (counts) => counts.confirmed + counts.unverified + counts.not_reproduced;

function labStrip() {
  const { lab, job } = state;
  if (lab.docker) return el("div", { className: "lab" }, el("p", {}, t("no_docker")), button(t("look_again"), () => show(true), true));
  if (job.kind === "lab_on" && !job.over) return el("div", { className: "lab" }, el("p", { role: "status" }, t("lab_starting")));
  if (job.kind === "lab_off" && !job.over) return el("div", { className: "lab" }, el("p", { role: "status" }, t("lab_stopping")));
  const failed = job.kind === "lab_on" && job.reason && !lab.on ? el("p", { className: "problem" }, explain(job)) : null;
  return el("div", { className: "lab" },
    el("div", {}, el("p", {}, el("strong", {}, t(lab.foreign ? "lab_foreign" : lab.on ? "lab_on" : "lab_off")), " ", lab.foreign ? "" : t("lab_about")), failed),
    button(t(lab.on || lab.foreign ? "turn_off" : "turn_on"), async () => { await call("lab", { on: !(lab.on || lab.foreign) }); show(true); }, true));
}

function runTable() {
  const title = el("h2", {}, t("runs"));
  if (!state.runs.length) return [title, el("p", {}, t("no_runs"))];
  const row = (run) => el("tr", {},
    el("td", {}, run.going ? t("going") : run.started ? moment(run.started) : ""),
    el("td", {}, link(place("run", run.name), run.going || run.started ? t(`kind_${run.kind}`) : run.name)),
    el("td", {}, run.engagement),
    el("td", {}, run.going ? t("going") : run.counts ? t("counts", run.counts) : run.kind === "test" && run.reason === "finished" ? t("found", { n: run.findings })
      : run.reason ? ending(run.reason) : !run.started ? "" : run.kind === "test" ? t("broke_off_found", { n: run.findings }) : t("broke_off")),
    el("td", {}, run.going ? "" : run.seal ? known("error", run.seal, "log_bad") : t("sealed")));
  return [title, el("table", {}, el("thead", {}, el("tr", {}, ["when", "what", "agreement", "outcome", "log"].map((name) => el("th", { scope: "col" }, t(name))))),
    el("tbody", {}, state.runs.map(row)))];
}
const ending = (reason) => (reason ? known("end", reason, "end_other") : "");

// --- agreements --------------------------------------------------------------------------------------

function agreements() {
  const row = (one) => el("tr", {}, el("td", {}, el("strong", {}, one.id)), el("td", {}, one.terms ? date(one.terms.until) : ""),
    el("td", {}, one.problem ? known("error", one.problem, "end_other") : one.now ? t("ready") : t("error_outside_window")),
    el("td", {}, one.terms ? link(place("sign", one.file), t(one.problem === "signature_missing" ? "read_sign" : "read")) : ""));
  const list = state.agreements.length
    ? el("table", {}, el("thead", {}, el("tr", {}, ["agreement", "until", "state"].map((name) => el("th", { scope: "col" }, t(name))), el("th", {}))),
      el("tbody", {}, state.agreements.map(row)))
    : el("p", {}, t("no_agreements"));
  const holder = box(), pem = el("textarea", { spellcheck: false }), print = box();
  return [el("h1", {}, t("agree_title")), el("p", {}, t("agree_about")), el("div", { className: "acts" }, button(t("new_agreement"), () => go("/new"))),
    el("h2", {}, t("agreements")), list, el("p", { className: "quiet small" }, t("agree_folder")),
    el("h2", {}, t("trusted_keys")), keyList(),
    el("details", {}, el("summary", {}, t("trust_title")), form(async () => {
      await call("trust", { name: holder.value, public: pem.value, fingerprint: print.value });
      await show(true);
      say(t("trusted"));
    }, el("p", {}, t("trust_about")), field(t("holder"), holder), field(t("public_key"), pem), field(t("fingerprint"), print),
    el("div", { className: "acts" }, submit(t("trust_do")))))];
}
const keyList = () => (state.keys.trusted.length
  ? el("table", {}, el("tbody", {}, state.keys.trusted.map((key) => el("tr", {}, el("td", {}, key.name), el("td", {}, el("code", {}, key.id))))))
  : el("p", {}, state.keys.problem ? explain({ reason: state.keys.problem }) : t("t_none")));

function terms(id, given) {
  const row = (label, value) => el("div", {}, el("dt", {}, t(label)), el("dd", {}, value));
  return el("dl", { className: "terms" }, row("agreement", id),
    row("t_targets", given.targets.map((target) => t(target.addresses.length ? "t_ports_at" : "t_ports", { host: target.host, ports: target.ports.join(", "), addresses: target.addresses.join(", ") })).join("; ")),
    row("t_denied", given.denied.join(", ") || t("t_none")), row("t_changes", given.changes.join("; ") || t("t_changes_none")),
    row("t_valid", t("t_from_until", { from: full(given.from), until: full(given.until) })),
    given.windows.length ? row("t_windows", given.windows.map((window) => `${window.days.join(", ")} ${window.from}-${window.to} ${window.tz}`).join("; ")) : null,
    row("t_limits", t("t_limits_value", given)), row("t_models", given.models.map((kind) => t(`model_${kind}`)).join("; ")),
    row("t_client", `${given.client}, ${given.contract}`), row("t_operator", given.operator), row("t_signer", given.approver),
    row("t_key", el("code", {}, given.key)));
}

function signing(shown, back) {
  const typed = box(), key = keyChoice(state.keys.own.find((own) => own.id === shown.terms.key)), word = secretBox();
  return form(async () => {
    await call("sign", { sha256: shown.sha256, typed: typed.value, key: key.value, passphrase: word.value });
    addEventListener("hashchange", () => say(t("signed", { id: shown.id })), { once: true });
    go("/home");
  }, field(t("type_id", { id: shown.id }), typed), field(t("key"), key), field(t("passphrase"), word),
  el("div", { className: "acts" }, submit(t("sign")), back));
}
const keyChoice = (chosen) => choice(state.keys.own.map((own) => [own.name, own.name]), chosen && chosen.name);

async function signOne(file) {
  const one = state.agreements.find((each) => each.file === file), shown = await call("review", { file });
  const open = one && one.problem === "signature_missing";
  return [el("h1", {}, shown.id), el("p", {}, open ? t("nothing_yet") : one && one.problem ? known("error", one.problem, "end_other") : t("ready")),
    terms(shown.id, shown.terms), open && state.keys.own.length ? signing(shown, "") : ""];
}

// What was filled in stays while the person goes back and forth. Passphrases are never part of it.
let draft = null;
function newAgreement(_, mine) {
  const day = new Date().toISOString().slice(0, 10).replaceAll("-", "");
  let count = 1;
  while (state.agreements.some((one) => one.id === `LAB-${day}-${count}`)) count++;
  draft = draft || { step: 1, person: "", key: "", id: `LAB-${day}-${count}`, days: 7, denied: "/payment/*", minutes: 30, steps: 40, usd: 2, models: ["self-hosted"] };
  return [draftOne, draftTwo, draftThree][draft.step - 1](mine);
}
const draftTitle = () => [el("p", { className: "steps" }, t("form_step", { n: draft.step })), el("h1", {}, t(`form_${draft.step}`))];
const turn = (step) => { draft.step = step; return show(); };

function draftOne() {
  const person = box(draft.person, { required: true, autocomplete: "name" });
  const own = state.keys.own, fresh = () => key.value === "";
  const key = choice([...own.map((one) => [one.name, one.name]), ["", t("key_new")]], draft.key || (own[0] ? own[0].name : ""));
  const name = box("my-key"), first = secretBox({ autocomplete: "new-password" }), again = secretBox({ autocomplete: "new-password" });
  const making = el("div", {}, field(t("key_name"), name, t("key_name_about")), field(t("passphrase"), first, t("passphrase_about")), field(t("passphrase_again"), again));
  const send = submit(t("continue"));
  const adapt = () => { making.hidden = !fresh(); send.textContent = t(fresh() ? "make_key" : "continue"); };
  key.addEventListener("change", adapt);
  adapt();
  return [...draftTitle(), form(async () => {
    draft.person = person.value;
    if (fresh()) await call("key", { name: name.value, passphrase: first.value, again: again.value });
    draft.key = fresh() ? name.value : key.value;
    await turn(2);
  }, field(t("person"), person, t("person_about")), field(t("key"), key, t("key_about")), making, el("div", { className: "acts" }, send))];
}

function draftTwo() {
  const id = box(draft.id, { required: true }), days = number(draft.days, 1, 366), denied = el("textarea", { value: draft.denied, spellcheck: false });
  const minutes = number(draft.minutes, 1, 1440), steps = number(draft.steps, 1, 1000), usd = number(draft.usd, 0.01, 10000, "any");
  const models = state.models.map(({ kind }) => el("input", { type: "checkbox", value: kind, checked: draft.models.includes(kind) }));
  const keep = () => Object.assign(draft, { id: id.value.trim(), days: days.valueAsNumber, denied: denied.value, minutes: minutes.valueAsNumber,
    steps: steps.valueAsNumber, usd: usd.valueAsNumber, models: models.filter((one) => one.checked).map((one) => one.value) });
  return [...draftTitle(), form(async () => { keep(); draft.shown = await call("draft", {
    id: draft.id, person: draft.person, key: draft.key, days: draft.days, deny_paths: draft.denied.split("\n").map((line) => line.trim()).filter(Boolean),
    minutes: draft.minutes, steps: draft.steps, usd: draft.usd, models: draft.models }); await turn(3); },
  el("div", { className: "field" }, el("strong", {}, t("target")), el("p", {}, t("target_about"))),
  field(t("id"), id), field(t("days"), days), field(t("denied"), denied, t("denied_about")),
  el("fieldset", {}, el("legend", {}, t("t_limits")), el("p", { className: "quiet small" }, t("limits_about")),
    el("div", { className: "together" }, field(t("minutes"), minutes), field(t("steps"), steps), field(t("usd"), usd))),
  el("fieldset", {}, el("legend", {}, t("models")), el("p", { className: "quiet small" }, t("models_about")), models.map((input) => pick(input, input.value))),
  el("div", { className: "acts" }, submit(t("show_agreement")), button(t("back"), () => { keep(); return turn(1); }, true)))];
}
const pick = (input, kind, note) => el("label", { className: "pick" }, input, el("span", {}, t(`model_${kind}`)), el("span", { className: "quiet small" }, note || t(`about_${kind}`)));

function draftThree() {
  const shown = draft.shown, made = signing(shown, button(t("back"), () => turn(2), true));
  made.addEventListener("submit", () => addEventListener("hashchange", () => { draft = null; }, { once: true }));
  return [...draftTitle(), el("p", {}, t("nothing_yet")), terms(shown.id, shown.terms), made];
}

// --- a test and a check --------------------------------------------------------------------------------

function blocked() {
  if (going()) return [el("p", {}, t("busy_note")), el("div", { className: "acts" }, button(t("watch"), () => go(place("run", going()))))];
  return null;
}

function needLab(mine) {
  if (state.lab.on) return "";
  if (!state.job.over && state.job.kind) later(mine, () => { call("state").then((now) => {
    if (mine !== visit) return;
    state = now;
    const old = page.querySelector(".lab");
    if (old) old.replaceWith(needLab(mine) || "");
    page.querySelectorAll("[type=submit]").forEach((send) => { send.disabled = !state.lab.on; });
  }); }, 1500);
  const strip = labStrip(), start = strip.querySelector("button");
  if (start && !state.lab.docker) start.replaceWith(button(t("turn_on"), async () => { const { job } = await call("lab", { on: true }); state.job = job; strip.replaceWith(needLab(mine)); }, true));
  return strip;
}

function testForm(_, mine) {
  const title = el("h1", {}, t("test_title")), usable = state.agreements.filter((one) => !one.problem);
  if (blocked()) return [title, ...blocked()];
  if (!usable.length) return [title, el("p", {}, t("need_agreement")), el("div", { className: "acts" }, button(t("new_agreement"), () => go("/new")))];
  const file = choice(usable.map((one) => [one.file, one.id])), key = keyChoice(), word = secretBox(), goal = el("textarea", { maxLength: 4000 });
  const name = box(), url = box("http://127.0.0.1:11434/v1"), models = el("fieldset"), about = el("p", { className: "quiet small" });
  const urlField = field(t("model_url"), url), nameNote = el("div");
  const chosen = () => models.querySelector("input:checked");
  const adapt = () => {
    const self = chosen() && chosen().value === "self-hosted";
    urlField.hidden = !self;
    nameNote.textContent = t(self ? "model_name_need" : "model_name_free");
  };
  const list = () => {
    const given = usable.find((one) => one.file === file.value).terms, open = state.models.filter((model) => given.models.includes(model.kind));
    const first = open.find((model) => !model.missing);
    about.textContent = t("t_limits_value", given);
    models.replaceChildren(el("legend", {}, t("which_model")), ...open.map(({ kind, missing }) => {
      const note = !missing ? "" : t(missing === "claude" ? "missing_program" : missing.includes("[") ? "missing_package" : "missing_key", { name: missing });
      return pick(el("input", { type: "radio", name: "model", value: kind, required: true, disabled: Boolean(missing), checked: first && first.kind === kind, onchange: adapt }), kind, note);
    }));
    adapt();
  };
  file.addEventListener("change", list);
  list();
  const send = submit(t("start"));
  send.disabled = !state.lab.on;
  return [title, needLab(mine), form(async () => {
    const { job } = await call("test", { file: file.value, model: chosen() ? chosen().value : "", name: name.value.trim(),
      url: url.value.trim(), goal: goal.value, key: key.value, passphrase: word.value });
    go(place("run", job.run));
  }, field(t("agreement"), file), about, models, field(t("model_name"), name, nameNote), urlField, field(t("goal"), goal, t("goal_about")),
  field(t("key"), key), field(t("passphrase"), word, t("seal_about")), el("div", { className: "acts" }, send))];
}

async function checkForm(run, mine) {
  const title = el("h1", {}, t("check_title"));
  if (blocked()) return [title, ...blocked()];
  const plan = await call("plan", { run }), key = keyChoice(), word = secretBox(), send = submit(t("start_check"));
  send.disabled = !state.lab.on;
  return [title, el("p", {}, t("check_about")), needLab(mine),
    el("table", {}, el("tbody", {}, plan.findings.map((finding) => el("tr", {}, el("td", {}, String(finding.number)), el("td", {}, finding.title,
      finding.changes.length ? el("div", { className: "quiet small" }, t("may_change", { requests: finding.changes.join(", "), most: plan.most })) : ""))))),
    form(async () => {
      const { job } = await call("check", { run, key: key.value, passphrase: word.value });
      go(place("run", job.run));
    }, field(t("key"), key), field(t("passphrase"), word, t("seal_about")), el("div", { className: "acts" }, send))];
}

// --- watching a run ---------------------------------------------------------------------------------------

function watch(run, mine) {
  const title = el("h1"), spent = el("p", { className: "spent" }), through = el("p", { className: "quiet" }), acts = el("div");
  const after = el("div"), list = el("ol"), empty = el("p", { className: "quiet" }), side = el("span");
  const seen = { at: 0, step: 0, usd: 0, passed: 0, stopped: 0, replayed: 0, all: 0, started: 0, last: 0, kind: "test" };
  let stopping = false;
  const stop = button(t("stop"), async () => { stopping = true; await call("stop"); title.textContent = t("stopping"); });

  const line = (kind, inside, beyond = "") => {
    list.prepend(el("li", { className: `${kind} new` }, el("div", { className: "inside" }, el("span", {}, inside)), el("i"), el("div", { className: "beyond" }, beyond)));
  };
  const entry = ({ event, data, ts }, findings) => {
    seen.last = Date.parse(ts);
    if (event === "run_started") seen.started = seen.last;
    else if (event === "agent_started") seen.kind = "test";
    else if (event === "replay_started") [seen.kind, seen.all] = ["check", data.findings];
    else if (event === "model_asked") seen.step = data.step;
    else if (event === "model_answered" || event === "model_failed") seen.usd = data.usd;
    else if (event === "finding_reported") {
      const found = findings.find((one) => one.number === data.number);
      line("told report", t("reported", { n: data.number, title: found ? found.title : "" }));
    } else if (event === "finding_replayed") {
      seen.replayed++;
      line("told report", t("replayed", { n: data.number, status: t(data.status).toLowerCase() }));
    } else if (["request", "tunnel", "connection"].includes(event)) {
      const asked = !data.host ? t("unreadable") : el("span", { className: "address" }, data.method
        ? `${data.method} ${data.scheme}://${data.host}${[80, 443].includes(data.port) ? "" : `:${data.port}`}${data.path}` : `CONNECT ${data.host}:${data.port}`);
      seen[data.allowed ? "passed" : "stopped"]++;
      if (data.allowed) line("passed", asked, data.host);
      else line("stopped", [asked, el("span", { className: "why" }, known("why", data.reason, "why_other"))]);
    } else if (event === "cut") line("stopped", [el("span", { className: "address" }, data.host), el("span", { className: "why" }, t("why_cut", { reason: data.reason }))]);
  };

  const refresh = async () => {
    let more = false;
    try {
      const now = await call("follow", { run, at: seen.at });
      if (mine !== visit) return;
      now.entries.forEach((one) => entry(one, now.findings));
      [seen.at, more] = [now.at, now.more];
      paint(now.summary, now.problems);
      if (now.summary.going || more) later(mine, refresh, more ? 0 : 1000);
    } catch (problem) {
      if (mine !== visit) return;
      if (problem.reason !== "no_such_run") { // the run may well go on, so the button to stop it stays
        title.textContent = explain(problem);
        later(mine, refresh, 3000);
        return;
      }
      state = await call("state");
      if (mine !== visit) return;
      if (state.job.run === run && !state.job.over) {
        title.textContent = stopping ? t("stopping") : t("run_preparing");
        spent.textContent = t("run_preparing_about");
        if (!stop.isConnected) acts.replaceChildren(stop);
        later(mine, refresh, 1000);
      } else {
        title.textContent = explain(state.job.run === run ? state.job : problem);
        spent.replaceChildren();
        acts.replaceChildren();
      }
    }
  };

  const paint = (summary, problems) => {
    const checking = seen.kind === "check", one = state.agreements.find((each) => each.id === summary.engagement);
    const minutes = Math.floor(((summary.going ? Date.now() : seen.last) - seen.started) / 60000);
    side.textContent = t(checking ? "side_in_check" : "side_in");
    title.textContent = !summary.going ? ending(summary.reason) || explain({ reason: summary.seal }) : t(stopping ? "stopping" : checking ? "check_going" : "run_going");
    spent.textContent = checking ? t("spent_check", { done: seen.replayed, all: seen.all }) : one && one.terms ? t("spent", {
      step: seen.step, steps: one.terms.steps, minutes: Math.max(minutes, 0), most_minutes: one.terms.minutes, cost: seen.usd.toFixed(2), usd: one.terms.usd }) : "";
    through.textContent = t("passed_n", seen);
    empty.textContent = list.children.length ? "" : t(summary.going ? "waiting" : "none_made");
    if (summary.going) { if (!stop.isConnected) acts.replaceChildren(stop); return; }
    acts.replaceChildren(checking && !summary.seal ? button(t("open_report"), () => go(place("report", run)))
      : summary.findings && !summary.seal ? button(t("check_n", { n: summary.findings }), () => go(place("check", run))) : "");
    after.replaceChildren(
      ...problems.map((problem) => el("p", { className: "problem" }, problem)),
      seen.kind === "test" && !summary.findings ? el("p", {}, t("nothing_found")) : "",
      summary.seal ? el("p", { className: "problem" }, t("log_bad", { reason: known("error", summary.seal, "end_other") }))
        : el("p", { className: "quiet small" }, t("log_ok"), " ", el("code", {}, summary.head)));
  };

  title.textContent = t("run_preparing");
  later(mine, refresh, 0);
  return [el("div", { className: "head" }, el("div", {}, title, spent, through), acts), after,
    el("section", { className: "wall" }, el("div", { className: "sides" }, side, el("i"), el("span", {}, t("side_out"))), list), empty];
}

// --- the report -------------------------------------------------------------------------------------------

async function reportPage(run) {
  const { content, words, folder } = await call("report", { run }), word = words[settings.language];
  const summary = state.runs.find((one) => one.name === run);
  const request = (one) => el("pre", {}, [`${one.method} ${one.url}`, ...one.headers.map(([name, value]) => `${name}: ${value}`), ...(one.body ? ["", one.body] : [])].join("\n"));
  const part = (label, requests) => (requests.length ? [el("h4", {}, word[label]), ...requests.map(request)] : []);
  const result = (finding) => {
    const rejected = finding.status === "not_reproduced";
    return el("section", { className: "result" },
      el("h3", { className: "words" }, `${finding.number}. ${finding.title}`),
      el("p", {}, el("span", { className: finding.status === "confirmed" ? "verdict sure" : "verdict" }, t(finding.status)),
        rejected ? "" : `, ${word[finding.severity].toLowerCase()} (${finding.score.toFixed(1)}), CWE-${finding.cwe}`),
      el("p", {}, word[`why_${finding.reason}`].replace("{detail}", () => finding.detail)),
      rejected ? "" : [el("p", { className: "quiet small" }, t("score_about")), el("h4", {}, word.impact), el("p", { className: "words" }, finding.impact), el("h4", {}, word.fix), el("p", { className: "words" }, finding.fix)],
      el("details", {}, el("summary", {}, t("evidence")), ...part(rejected ? "claimed" : "attack", finding.attack),
        el("h4", {}, word.expect), el("pre", {}, finding.expect.map((one) => [one.part, one.name, one.test, JSON.stringify(one.value)].filter(Boolean).join(" ")).join("\n")),
        ...part("control", finding.control), ...part("own", finding.own)));
  };
  const save = button(t("save_report"), async () => { await call("write_report", { run }); return show(true); }, true);
  return [el("div", { className: "head" }, el("div", {}, el("h1", {}, t("report_title", { id: content.engagement })),
    el("p", { className: "spent" }, content.findings.length ? t("counts", content.counts) : t("no_findings_report"))), summary && summary.report ? "" : save),
  el("p", {}, t("report_care")), ...(summary && summary.report ? [el("p", { className: "quiet small" }, t("saved", { folder }))] : []),
  ...content.findings.map(result)];
}

addEventListener("hashchange", () => { said.replaceChildren(); show(); });
show();
