const templates = {
  "auth-failure": {
    ruleId: "100100",
    level: "8",
    frequency: "5",
    timeframe: "120",
    description: "Multiple failed SSH authentication attempts from same source IP",
    groups: "authentication_failed,pci_dss_10.2.4,gpg13_7.1",
    decodedAs: "",
    ifSid: "5716",
    ifGroup: "",
    ifMatchedSid: "",
    sameSourceIp: "yes",
    ignore: "60",
    mitre: "T1110",
    options: "no_full_log",
    nodes: [
      { type: "field", name: "srcip", value: ".+", relation: "match", negate: false },
      { type: "regex", value: "Failed password|authentication failure", negate: false },
    ],
  },
  "privilege-change": {
    ruleId: "100110",
    level: "10",
    frequency: "",
    timeframe: "",
    description: "Linux privilege escalation command detected",
    groups: "privilege_escalation,linux,gdpr_IV_35.7.d",
    decodedAs: "",
    ifSid: "5402",
    ifGroup: "",
    ifMatchedSid: "",
    sameSourceIp: "",
    ignore: "",
    mitre: "T1548,T1059",
    options: "",
    nodes: [{ type: "regex", value: "sudo|su root|chmod 4777|setuid", negate: false }],
  },
  "web-attack": {
    ruleId: "100120",
    level: "12",
    frequency: "",
    timeframe: "",
    description: "Possible web application attack in request URI",
    groups: "web,attack,owasp_top_10",
    decodedAs: "json",
    ifSid: "",
    ifGroup: "web",
    ifMatchedSid: "",
    sameSourceIp: "",
    ignore: "",
    mitre: "T1190",
    options: "no_full_log",
    nodes: [
      { type: "field", name: "url", value: "(union select|../|<script|cmd=|/etc/passwd)", relation: "regex", negate: false },
      { type: "field", name: "status", value: "200|500", relation: "regex", negate: false },
    ],
  },
  "malware-alert": {
    ruleId: "100130",
    level: "13",
    frequency: "",
    timeframe: "",
    description: "Endpoint malware detection from security telemetry",
    groups: "malware,endpoint,gdpr_IV_35.7.d",
    decodedAs: "json",
    ifSid: "",
    ifGroup: "",
    ifMatchedSid: "",
    sameSourceIp: "",
    ignore: "",
    mitre: "T1204,T1059",
    options: "",
    nodes: [
      { type: "field", name: "event.module", value: "edr|antivirus", relation: "regex", negate: false },
      { type: "field", name: "threat.name", value: ".+", relation: "match", negate: false },
    ],
  },
  blank: {
    ruleId: "100000",
    level: "5",
    frequency: "",
    timeframe: "",
    description: "",
    groups: "",
    decodedAs: "",
    ifSid: "",
    ifGroup: "",
    ifMatchedSid: "",
    sameSourceIp: "",
    ignore: "",
    mitre: "",
    options: "",
    nodes: [],
  },
};

const fields = [
  "ruleId",
  "level",
  "frequency",
  "timeframe",
  "description",
  "groups",
  "decodedAs",
  "ifSid",
  "ifGroup",
  "ifMatchedSid",
  "sameSourceIp",
  "ignore",
  "mitre",
  "options",
];

let state = structuredClone(templates["auth-failure"]);
let wrapInGroup = true;

const $ = (selector) => document.querySelector(selector);
const nodesEl = $("#nodes");
const outputEl = $("#xmlOutput");
const warningsEl = $("#warnings");

function xmlEscape(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

function splitCsv(value) {
  return String(value || "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function wazuhGroupList(value) {
  const items = splitCsv(value);
  return items.length ? `${items.join(",")},` : "";
}

function collectForm() {
  fields.forEach((field) => {
    state[field] = $(`#${field}`).value.trim();
  });
}

function loadState(nextState) {
  state = structuredClone(nextState);
  fields.forEach((field) => {
    $(`#${field}`).value = state[field] || "";
  });
  renderNodes();
  updateOutput();
}

function addNode(type) {
  const defaults = {
    field: { type: "field", name: "data.field", value: "expected-value", relation: "match", negate: false },
    regex: { type: "regex", value: "pattern", negate: false },
    list: { type: "list", lookup: "match_key", path: "etc/lists/example", field: "srcip", negate: false },
  };

  state.nodes.push(defaults[type]);
  renderNodes();
  updateOutput();
}

function flattenObject(value, prefix = "") {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return prefix ? { [prefix]: value } : {};
  }

  return Object.entries(value).reduce((acc, [key, child]) => {
    const path = prefix ? `${prefix}.${key}` : key;
    if (child && typeof child === "object" && !Array.isArray(child)) {
      Object.assign(acc, flattenObject(child, path));
    } else {
      acc[path] = Array.isArray(child) ? child.join(",") : child;
    }
    return acc;
  }, {});
}

function parseSampleLog(raw) {
  const sample = raw.trim();
  if (!sample) return [];

  try {
    const parsed = JSON.parse(sample);
    if (!state.decodedAs) $("#decodedAs").value = "json";
    return Object.entries(flattenObject(parsed));
  } catch {
    const pairs = [];
    const pattern = /([A-Za-z0-9_.-]+)=("[^"]+"|'[^']+'|[^\s,]+)/g;
    let match;
    while ((match = pattern.exec(sample))) {
      pairs.push([match[1], match[2].replace(/^["']|["']$/g, "")]);
    }
    return pairs;
  }
}

function analyzeSampleLog() {
  collectForm();
  const pairs = parseSampleLog($("#sampleLog").value);
  const usefulPairs = pairs
    .filter(([, value]) => value !== "" && value !== null && value !== undefined)
    .slice(0, 8);

  state.nodes = usefulPairs.map(([key, value]) => ({
    type: "field",
    name: key,
    value: String(value),
    relation: String(value).length > 48 ? "regex" : "match",
    negate: false,
  }));

  if (!state.description && usefulPairs[0]) {
    $("#description").value = `Match ${usefulPairs[0][0]} activity`;
  }

  if (!state.groups) {
    $("#groups").value = "local,custom_rules";
  }

  collectForm();
  renderNodes();
  updateOutput();
}

function renderNodes() {
  nodesEl.innerHTML = "";

  if (!state.nodes.length) {
    const empty = document.createElement("div");
    empty.className = "warning";
    empty.textContent = "No match nodes yet. Add a field, regex, or CDB list condition.";
    nodesEl.appendChild(empty);
    return;
  }

  state.nodes.forEach((node, index) => {
    const card = document.createElement("article");
    card.className = "node";
    card.innerHTML = nodeTemplate(node, index);
    nodesEl.appendChild(card);
  });
}

function nodeTemplate(node, index) {
  const title = node.type === "field" ? "Field Match" : node.type === "regex" ? "Regex Match" : "CDB List";
  const checked = node.negate ? "checked" : "";

  if (node.type === "field") {
    return `
      <div class="node-head">
        <span class="node-title">${title}</span>
        <button class="remove-node" data-remove="${index}" type="button" aria-label="Remove node">x</button>
      </div>
      <div class="node-grid">
        <label>Field name<input data-node="${index}" data-key="name" value="${xmlEscape(node.name)}"></label>
        <label>Match type
          <select data-node="${index}" data-key="relation">
            <option value="match" ${node.relation === "match" ? "selected" : ""}>Exact/text match</option>
            <option value="regex" ${node.relation === "regex" ? "selected" : ""}>Regex</option>
          </select>
        </label>
        <label class="wide">Value<input data-node="${index}" data-key="value" value="${xmlEscape(node.value)}"></label>
        <label><span><input type="checkbox" data-node="${index}" data-key="negate" ${checked}> Negate condition</span></label>
      </div>
    `;
  }

  if (node.type === "regex") {
    return `
      <div class="node-head">
        <span class="node-title">${title}</span>
        <button class="remove-node" data-remove="${index}" type="button" aria-label="Remove node">x</button>
      </div>
      <div class="node-grid">
        <label class="wide">Pattern<input data-node="${index}" data-key="value" value="${xmlEscape(node.value)}"></label>
        <label><span><input type="checkbox" data-node="${index}" data-key="negate" ${checked}> Negate condition</span></label>
      </div>
    `;
  }

  return `
    <div class="node-head">
      <span class="node-title">${title}</span>
      <button class="remove-node" data-remove="${index}" type="button" aria-label="Remove node">x</button>
    </div>
    <div class="node-grid">
      <label>Lookup
        <select data-node="${index}" data-key="lookup">
          <option value="match_key" ${node.lookup === "match_key" ? "selected" : ""}>match_key</option>
          <option value="not_match_key" ${node.lookup === "not_match_key" ? "selected" : ""}>not_match_key</option>
          <option value="address_match_key" ${node.lookup === "address_match_key" ? "selected" : ""}>address_match_key</option>
        </select>
      </label>
      <label>Field<input data-node="${index}" data-key="field" value="${xmlEscape(node.field)}"></label>
      <label class="wide">List path<input data-node="${index}" data-key="path" value="${xmlEscape(node.path)}"></label>
      <label><span><input type="checkbox" data-node="${index}" data-key="negate" ${checked}> Negate condition</span></label>
    </div>
  `;
}

function nodeToXml(node, indent) {
  const negated = node.negate ? ' negate="yes"' : "";

  if (node.type === "field") {
    const type = node.relation === "regex" ? ' type="pcre2"' : "";
    return `${indent}<field name="${xmlEscape(node.name)}"${type}${negated}>${xmlEscape(node.value)}</field>`;
  }

  if (node.type === "regex") {
    return `${indent}<regex type="pcre2"${negated}>${xmlEscape(node.value)}</regex>`;
  }

  return `${indent}<list field="${xmlEscape(node.field)}" lookup="${xmlEscape(node.lookup)}"${negated}>${xmlEscape(node.path)}</list>`;
}

function generateXml() {
  const attrs = [`id="${xmlEscape(state.ruleId)}"`, `level="${xmlEscape(state.level)}"`];

  if (state.frequency) attrs.push(`frequency="${xmlEscape(state.frequency)}"`);
  if (state.timeframe) attrs.push(`timeframe="${xmlEscape(state.timeframe)}"`);
  if (state.ignore) attrs.push(`ignore="${xmlEscape(state.ignore)}"`);

  const lines = [`  <rule ${attrs.join(" ")}>`];

  if (state.decodedAs) lines.push(`    <decoded_as>${xmlEscape(state.decodedAs)}</decoded_as>`);
  if (state.ifSid) lines.push(`    <if_sid>${xmlEscape(state.ifSid)}</if_sid>`);
  if (state.ifGroup) lines.push(`    <if_group>${xmlEscape(state.ifGroup)}</if_group>`);
  if (state.ifMatchedSid) lines.push(`    <if_matched_sid>${xmlEscape(state.ifMatchedSid)}</if_matched_sid>`);
  if (state.sameSourceIp === "yes") lines.push("    <same_source_ip />");

  state.nodes.forEach((node) => lines.push(nodeToXml(node, "    ")));

  if (state.description) lines.push(`    <description>${xmlEscape(state.description)}</description>`);

  const groups = wazuhGroupList(state.groups);
  if (groups) lines.push(`    <group>${xmlEscape(groups)}</group>`);

  splitCsv(state.options).forEach((option) => {
    lines.push(`    <options>${xmlEscape(option)}</options>`);
  });

  const mitreIds = splitCsv(state.mitre);
  if (mitreIds.length) {
    lines.push("    <mitre>");
    mitreIds.forEach((id) => lines.push(`      <id>${xmlEscape(id)}</id>`));
    lines.push("    </mitre>");
  }

  lines.push("  </rule>");

  if (!wrapInGroup) return lines.map((line) => line.replace(/^  /, "")).join("\n");

  return ['<group name="local,custom_rules,">', ...lines, "</group>"].join("\n");
}

function validate() {
  const warnings = [];
  const id = Number(state.ruleId);
  const level = Number(state.level);

  if (!state.ruleId || Number.isNaN(id)) warnings.push("Rule ID is required.");
  if (id && (id < 100000 || id > 120000)) warnings.push("Wazuh recommends custom rule IDs between 100000 and 120000.");
  if (!state.level || Number.isNaN(level) || level < 0 || level > 16) warnings.push("Level must be between 0 and 16.");
  if (!state.description) warnings.push("Description is required for readable alerts.");
  if (!state.ifSid && !state.ifGroup && !state.decodedAs && !state.nodes.length) {
    warnings.push("Add at least one parent matcher or condition node.");
  }
  if (state.frequency && !state.timeframe) warnings.push("Frequency rules usually need a timeframe.");
  if (state.sameSourceIp === "yes" && !state.frequency) warnings.push("same_source_ip is most useful with frequency and timeframe.");

  state.nodes.forEach((node, index) => {
    if (node.type === "field" && (!node.name || !node.value)) warnings.push(`Field node ${index + 1} needs a name and value.`);
    if (node.type === "regex" && !node.value) warnings.push(`Regex node ${index + 1} needs a pattern.`);
    if (node.type === "list" && (!node.field || !node.path)) warnings.push(`CDB list node ${index + 1} needs a field and list path.`);
  });

  return warnings;
}

function updateScore(warnings) {
  const required = [state.ruleId, state.level, state.description];
  let score = required.filter(Boolean).length * 20;
  if (state.ifSid || state.ifGroup || state.decodedAs) score += 15;
  if (state.nodes.length) score += 15;
  if (state.groups) score += 10;
  if (state.mitre) score += 10;
  score = Math.max(0, Math.min(100, score - warnings.length * 8));

  $("#score").textContent = `${score}%`;
  $("#scoreText").textContent =
    score >= 90 ? "Rule looks ready for review and testing." : "Resolve warnings and add classification for a stronger rule.";
}

function updateOutput() {
  collectForm();
  const warnings = validate();
  outputEl.textContent = generateXml();
  $("#statusText").textContent = warnings.length ? `${warnings.length} warning${warnings.length === 1 ? "" : "s"}` : "Ready";
  warningsEl.innerHTML = warnings.map((warning) => `<div class="warning">${xmlEscape(warning)}</div>`).join("");
  updateScore(warnings);
}

function download(filename, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

document.addEventListener("input", (event) => {
  const target = event.target;
  if (target.dataset.node) {
    const node = state.nodes[Number(target.dataset.node)];
    node[target.dataset.key] = target.type === "checkbox" ? target.checked : target.value;
    updateOutput();
    return;
  }
  updateOutput();
});

document.addEventListener("click", async (event) => {
  const target = event.target;

  if (target.matches("[data-template]")) {
    document.querySelectorAll(".template-btn").forEach((button) => button.classList.remove("active"));
    target.classList.add("active");
    loadState(templates[target.dataset.template]);
  }

  if (target.dataset.remove) {
    state.nodes.splice(Number(target.dataset.remove), 1);
    renderNodes();
    updateOutput();
  }

  if (target.id === "addFieldBtn") addNode("field");
  if (target.id === "addRegexBtn") addNode("regex");
  if (target.id === "addListBtn") addNode("list");
  if (target.id === "analyzeBtn") analyzeSampleLog();
  if (target.id === "clearNodesBtn") {
    state.nodes = [];
    renderNodes();
    updateOutput();
  }
  if (target.id === "resetBtn") loadState(templates.blank);
  if (target.id === "wrapGroupBtn") {
    wrapInGroup = !wrapInGroup;
    target.textContent = wrapInGroup ? "Unwrap Group" : "Wrap In Group";
    updateOutput();
  }
  if (target.id === "copyBtn") {
    await navigator.clipboard.writeText(outputEl.textContent);
    target.textContent = "Copied";
    setTimeout(() => (target.textContent = "Copy XML"), 900);
  }
  if (target.id === "downloadBtn") download("local_rule.xml", outputEl.textContent, "application/xml");
  if (target.id === "exportBtn") {
    collectForm();
    download("wazuh-rule-generator.json", JSON.stringify(state, null, 2), "application/json");
  }
  if (target.id === "importBtn") $("#fileInput").click();
});

$("#fileInput").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (!file) return;
  const imported = JSON.parse(await file.text());
  loadState({ ...templates.blank, ...imported, nodes: imported.nodes || [] });
  event.target.value = "";
});

fields.forEach((field) => {
  $(`#${field}`).addEventListener("change", updateOutput);
});

loadState(state);
$("#wrapGroupBtn").textContent = "Unwrap Group";
