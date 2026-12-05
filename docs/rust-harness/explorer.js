"use strict";

const measurements = {
  wsl: [
    { name: "P95 API latency", unit: "ms", rust: 2.096, python: 8.880, digits: 3, lower: true, note: "95th percentile across the timed loopback requests." },
    { name: "Cold start", unit: "ms", rust: 78.13, python: 10190.95, digits: 2, lower: true, note: "Median elapsed time from process launch to an HTTP health response." },
    { name: "Peak RSS", unit: "MB", rust: 15.96, python: 202.19, digits: 2, lower: true, memory: true, note: "Median peak resident memory for the server process." },
    { name: "Throughput", unit: "req/s", rust: 1083.21, python: 213.44, digits: 2, lower: false, note: "Median requests per second for the five-endpoint workload." },
  ],
  windows: [
    { name: "P95 session list", unit: "ms", rust: 9.731, digits: 3, note: "Native Windows session list request. Five repetitions." },
    { name: "Median server boot", unit: "ms", rust: 520.925, digits: 3, note: "Native Windows time to the health endpoint. Five repetitions." },
    { name: "Peak working set", unit: "MB", rust: 13.84, digits: 2, note: "Peak resident working set of the native Windows process." },
    { name: "Median CLI launch", unit: "ms", rust: 11.209, digits: 3, note: "Native Windows version command. Five repetitions." },
  ],
};

const platformGroup = document.getElementById("platforms");
const metricGroup = document.getElementById("metrics");
const chart = document.getElementById("chart");
const platformButtons = [...platformGroup.querySelectorAll("button")];
let platform = "wsl";
let selected = 0;
let metricButtons = [];

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function formatValue(metric, number) {
  return number.toLocaleString("en-US", {
    minimumFractionDigits: metric.digits,
    maximumFractionDigits: metric.digits,
  }) + " " + metric.unit;
}

function headline(metric) {
  if (!metric.python) return formatValue(metric, metric.rust);
  if (metric.memory) return ((1 - metric.rust / metric.python) * 100).toFixed(1) + "% lower";
  const ratio = metric.lower ? metric.python / metric.rust : metric.rust / metric.python;
  return ratio.toFixed(2) + (metric.lower ? "× speedup" : "× higher");
}

function bar(metric, label, value, max, reference = false) {
  const row = element("div", reference ? "bar-row reference" : "bar-row");
  const track = element("div", "bar-track");
  track.setAttribute("aria-hidden", "true");
  const fill = element("span", "bar-fill");
  fill.style.width = (100 * value / max) + "%";
  track.append(fill);
  row.append(element("span", "", label), track, element("output", "", formatValue(metric, value)));
  return row;
}

function selectMetric(index) {
  selected = index;
  const metric = measurements[platform][selected];
  metricButtons.forEach((button, i) => button.setAttribute("aria-pressed", String(i === selected)));
  const guidance = metric.python
    ? (metric.lower ? " Lower is better." : " Higher is better.")
    : " This platform is a Rust-only baseline.";
  chart.replaceChildren(
    element("h3", "", metric.name),
    element("p", "", metric.note + guidance),
  );
  const max = Math.max(metric.rust, metric.python ?? 0);
  if (metric.python) chart.append(bar(metric, "Python", metric.python, max, true));
  chart.append(bar(metric, "Rust", metric.rust, max));
}

function selectPlatform(next) {
  platform = next;
  platformButtons.forEach(button => button.setAttribute("aria-pressed", String(button.dataset.platform === platform)));
  metricButtons = measurements[platform].map((metric, index) => {
    const button = element("button");
    button.type = "button";
    button.append(element("span", "", metric.name), element("strong", "", headline(metric)));
    button.addEventListener("click", () => selectMetric(index));
    return button;
  });
  metricGroup.replaceChildren(...metricButtons);
  selectMetric(0);
}

platformButtons.forEach(button => button.addEventListener("click", () => selectPlatform(button.dataset.platform)));
selectPlatform(platform);
platformGroup.hidden = false;
metricGroup.hidden = false;
chart.hidden = false;
