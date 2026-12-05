"use strict";

const order = document.getElementById("order");
const input = document.getElementById("report");
const submit = document.getElementById("submit");
const receipt = document.getElementById("receipt");
const download = document.getElementById("download");
const resume = document.getElementById("resume");
const refresh = document.getElementById("refresh");
const message = document.getElementById("message");
const receiptToken = location.pathname.match(/^\/order\/([0-9a-f]{64})$/)?.[1];
let draftToken;

function show(text) {
  message.textContent = text;
  message.hidden = !text;
}

async function request(path, options) {
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "请求失败，请稍后重试。");
  return data;
}

input.addEventListener("change", () => { draftToken = undefined; });
order.addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = input.files[0];
  if (!file || file.size > 2 * 1024 * 1024) {
    show("请选择不超过 2 MiB 的 report.json。");
    return;
  }
  if (!draftToken) {
    draftToken = Array.from(crypto.getRandomValues(new Uint8Array(32)),
      value => value.toString(16).padStart(2, "0")).join("");
  }
  submit.disabled = input.disabled = true;
  show("正在验证报告和创建订单…");
  try {
    const data = await request("/orders", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Report-Order": draftToken },
      body: file,
    });
    location.assign(data.checkout);
  } catch (error) {
    show(error.message);
    submit.disabled = input.disabled = false;
  }
});

async function receiptStatus() {
  refresh.disabled = true;
  show("正在查询支付状态…");
  try {
    const state = await request("/orders/" + receiptToken);
    download.href = "/orders/" + receiptToken + "/report";
    download.hidden = !state.paid;
    resume.hidden = state.paid || !state.checkout || state.expired;
    if (!resume.hidden) resume.href = state.checkout;
    if (state.paid) show("支付已确认，报告可下载。");
    else if (state.expired) show("本次支付会话已过期，可创建新订单。");
    else show("等待支付确认。");
  } catch (error) {
    show(error.message);
  } finally {
    refresh.disabled = false;
  }
}

if (receiptToken) {
  order.hidden = true;
  receipt.hidden = false;
  refresh.addEventListener("click", receiptStatus);
  receiptStatus();
}
