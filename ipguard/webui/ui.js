"use strict";

const q = (selector) => document.querySelector(selector);
const token = q('meta[name="ipguard-token"]').content;
const form = q("#scan-form");
const levels = {block: "禁用", high: "高风险", review: "待复核", notice: "履约提示", info: "信息"};
const perPage = 25;
let latest = null;
let page = 0;

function element(tag, value, className) {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = String(value);
  if (className) node.className = className;
  return node;
}

function link(name, url) {
  const node = element("a", name);
  node.href = url;
  node.target = "_blank";
  node.rel = "noopener noreferrer";
  return node;
}

function updateStatus(selector, message, error = false) {
  const node = q(selector);
  node.textContent = message;
  node.classList.toggle("error", error);
}

async function request(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: {"X-IPGuard-Token": token, ...options.headers}
  });
  if (!response.ok) {
    const payload = await response.json();
    throw new Error(payload.error || "请求失败");
  }
  return response;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const formData = new FormData(form);
  const run = q("#run");
  run.disabled = true;
  form.setAttribute("aria-busy", "true");
  updateStatus("#scan-status", "正在读取文件并核对证据…");
  try {
    const args = {
      project: formData.get("project").trim(),
      project_id: formData.get("project_id").trim(),
      scenario: formData.get("scenario"),
      markets: formData.get("markets"),
      commercial: formData.has("commercial"),
      modified: formData.has("modified"),
      standards_profile: formData.get("standards_profile"),
      sbom: formData.get("sbom").split(/\r?\n/).map((line) => line.trim()).filter(Boolean),
      reference: formData.get("reference").trim(),
      approvals: formData.get("approvals").trim()
    };
    const response = await request("/api/scan", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(args)
    });
    latest = await response.json();
    renderOverview(latest.report);
    updateStatus("#scan-status", "扫描完成。");
  } catch (error) {
    updateStatus("#scan-status", latest ? "本次扫描失败，页面保留上一次结果。" + error.message : error.message, true);
  } finally {
    run.disabled = false;
    form.removeAttribute("aria-busy");
  }
});

function renderOverview(report) {
  const verdict = q("#verdict");
  verdict.textContent = report.gate.blocked ? "需要处理" : "已通过配置的发布门槛";
  verdict.classList.toggle("blocked", report.gate.blocked);
  q("#result-meta").textContent = [report.project, report.as_of,
    report.gate.blocking_count + " 项达到门槛", report.approval_status.applied + " 项已审批"].join(" · ");
  const metricNodes = Object.entries(levels).map(([key, label]) => {
    const metric = element("div");
    metric.append(element("dt", label), element("dd", report.summary[key]));
    return metric;
  });
  q("#metrics").replaceChildren(...metricNodes);
  const skipped = Object.entries(report.coverage.skipped).map(([reason, count]) => reason + " " + count);
  q("#coverage-summary").textContent = [
    "已扫描 " + (report.counts.scanned_files || 0) + " 个文件",
    "组件记录 " + report.component_records, "导入证据 " + report.coverage.imports.length + " 份",
    "未分类文件 " + (report.counts.unclassified_files || 0),
    skipped.length ? "跳过与排除 " + skipped.join("、") : "无已记录的跳过项"
  ].join(" · ");
  const sources = Object.entries(report.market_links).flatMap(([market, links]) =>
    Object.entries(links).map(([label, url]) => link(market + " " + label, url)));
  q("#registry").replaceChildren(...sources);
  const {standards} = report;
  q("#standards-summary").textContent = "可用于企业发布门槛的 SBOM " + standards.qualifying_imports
    + " 份 · 标准声明 " + standards.declarations.length + " 处";
  const bomEvidence = standards.sboms.map((row) => element("li",
    [row.path, [row.standard, row.version].filter(Boolean).join(" "), row.status_label,
      "缺版本 " + row.missing_versions, "缺有效许可声明 " + row.missing_licenses,
      ...row.structural_gaps].join(" · ")));
  const declaredEvidence = standards.declarations.map((row) => element("li",
    row.path + ":" + row.line + " · 声明引用 " + row.standard));
  q("#standards-items").replaceChildren(...bomEvidence, ...declaredEvidence);
  const commercialItems = (report.commercial_review || []).map((row) =>
    element("li", row.domain + " · " + row.signals + " 条信号 · " + row.review));
  q("#commercial-items").replaceChildren(...commercialItems);
  for (const selector of ["#metrics", "#coverage", "#exports", "#results"]) q(selector).hidden = false;
  const categories = [...new Set(report.findings.map((row) => row.category))].sort();
  const options = ["", ...categories].map((name) => {
    const option = element("option", name || "全部类别");
    option.value = name;
    return option;
  });
  q("#category").replaceChildren(...options);
  q("#severity").value = "";
  q("#search").value = "";
  page = 0;
  updateStatus("#export-status", "");
  renderFindings();
}

function findingCard(row) {
  const card = element("article", undefined, "finding");
  const heading = element("h3");
  heading.append(element("span", levels[row.severity], "pill " + row.severity), document.createTextNode(row.category));
  const location = element("p", undefined, "location");
  location.append(element("code", row.path + (row.line ? ":" + row.line : "")));
  card.append(heading, location, element("p", row.evidence));
  if (row.selected_branch) card.append(element("p", "选用许可分支 " + row.selected_branch));
  card.append(element("p", "整改 " + row.recommendation), element("p", "负责人 " + row.owner, "secondary"));
  if (row.approval) card.append(element("p", "已审批 · " + row.approval.reason));
  const details = element("details");
  details.append(element("summary", "证据指纹"), element("p", row.code), element("code", row.id));
  if (row.sha256) details.append(element("p", "文件 SHA-256"), element("code", row.sha256));
  if (row.source) {
    const source = element("p");
    source.append(link("查看规则依据", row.source));
    details.append(source);
  }
  card.append(details);
  return card;
}

function renderFindings() {
  if (!latest) return;
  const severity = q("#severity").value;
  const category = q("#category").value;
  const term = q("#search").value.trim().toLowerCase();
  const filtered = latest.report.findings.filter((row) =>
    (!severity || row.severity === severity) && (!category || row.category === category) &&
    (!term || [row.path, row.evidence, row.code, row.license].join(" ").toLowerCase().includes(term)));
  const pages = Math.ceil(filtered.length / perPage);
  const visible = filtered.slice(page * perPage, (page + 1) * perPage);
  q("#visible-count").textContent = filtered.length + " 项";
  q("#rows").replaceChildren(...(visible.length ? visible.map(findingCard) : [element("p", "没有符合筛选条件的发现。")]));
  q("#pagination").hidden = pages <= 1;
  q("#page").textContent = (page + 1) + " / " + Math.max(1, pages);
  q("#previous").disabled = page === 0;
  q("#next").disabled = page + 1 >= pages;
}

for (const name of ["#severity", "#category", "#search"]) {
  q(name).addEventListener("input", () => {
    page = 0;
    renderFindings();
  });
}
q("#previous").addEventListener("click", () => { page -= 1; renderFindings(); });
q("#next").addEventListener("click", () => { page += 1; renderFindings(); });

q("#exports").addEventListener("click", async (event) => {
  const filename = event.target.dataset.export;
  if (!filename || !latest) return;
  try {
    const response = await request("/api/" + filename, {headers: {"X-IPGuard-Run": latest.run}});
    const url = URL.createObjectURL(await response.blob());
    const download = element("a");
    download.href = url;
    download.download = filename;
    download.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    updateStatus("#export-status", "已生成 " + filename);
  } catch (error) {
    updateStatus("#export-status", error.message, true);
  }
});
