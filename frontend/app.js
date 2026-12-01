const API = "/api";
const $ = selector => document.querySelector(selector);

function createElement(tag, className = "", text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

let selectedFiles = [];
let currentResult = null;
let selectedFindingIndex = 0;
let lastRenderedResult = null;

async function requestJson(path, options) {
  const response = await fetch(API + path, options);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.detail || response.statusText);
  return data;
}

function fileKey(file) {
  return `${file.name}:${file.size}:${file.lastModified}`;
}

function formatFileSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function renderSelectedFiles() {
  const panel = $("#file-selection");
  const list = $("#selected-files");
  list.replaceChildren();
  panel.hidden = selectedFiles.length === 0;

  selectedFiles.forEach((file, index) => {
    const item = createElement("li", "selected-file");
    const name = createElement(
      "span",
      "selected-file-name",
      `${file.name} (${formatFileSize(file.size)})`
    );
    const removeButton = createElement("button", "remove-file", "Remove");
    removeButton.type = "button";
    removeButton.setAttribute("aria-label", `Remove ${file.name}`);
    removeButton.addEventListener("click", () => removeSelectedFile(index));
    item.append(name, removeButton);
    list.append(item);
  });
}

function updateSelectedFiles(files) {
  const knownFiles = new Set(selectedFiles.map(fileKey));
  for (const file of files) {
    const key = fileKey(file);
    if (!knownFiles.has(key)) {
      selectedFiles.push(file);
      knownFiles.add(key);
    }
  }

  $("#file").value = "";
  renderSelectedFiles();
  $("#msg").textContent = selectedFiles.length
    ? `${selectedFiles.length} file(s) selected`
    : "";
}

function removeSelectedFile(index) {
  selectedFiles = selectedFiles.filter((_, fileIndex) => fileIndex !== index);
  $("#file").value = "";
  renderSelectedFiles();
  $("#msg").textContent = selectedFiles.length
    ? `${selectedFiles.length} file(s) selected`
    : "No files selected";
}

function clearSelectedFiles() {
  selectedFiles = [];
  $("#file").value = "";
  renderSelectedFiles();
  $("#msg").textContent = "No files selected";
}

$("#file").addEventListener("change", event => {
  updateSelectedFiles(event.target.files);
});
$("#clear-files").addEventListener("click", clearSelectedFiles);

const dropArea = $("#drop");
dropArea.addEventListener("dragover", event => {
  event.preventDefault();
  dropArea.classList.add("over");
});
dropArea.addEventListener("dragleave", () => {
  dropArea.classList.remove("over");
});
dropArea.addEventListener("drop", event => {
  event.preventDefault();
  dropArea.classList.remove("over");
  updateSelectedFiles(event.dataTransfer.files);
});

$("#go").addEventListener("click", async () => {
  const formData = new FormData();
  selectedFiles.forEach(file => formData.append("files", file));
  formData.append("code", $("#code").value);

  $("#go").disabled = true;
  $("#msg").textContent = "Uploading...";
  try {
    const { id } = await requestJson("/scans", {
      method: "POST",
      body: formData
    });
    await pollScan(id);
  } catch (error) {
    $("#msg").textContent = error.message;
  } finally {
    $("#go").disabled = false;
  }
});

async function pollScan(id) {
  while (true) {
    const scan = await requestJson(`/scans/${id}`);
    if (scan.result?.findings) renderResults(scan);

    if (scan.status === "done") {
      $("#msg").textContent = "Scan complete";
      loadHistory().catch(error => {
        $("#msg").textContent = error.message;
      });
      return;
    }
    if (scan.status === "error") {
      throw new Error(scan.result.error);
    }

    $("#msg").textContent =
      `Scanning ${scan.scanned_files} of ${scan.n_files} file(s)...`;
    await new Promise(resolve => setTimeout(resolve, 500));
  }
}

function renderResults(scan) {
  currentResult = scan.result;
  $("#results").hidden = false;

  const done = scan.status === "done";
  $("#title").textContent =
    `${done ? "Results" : "Live scan results"}: ${scan.n_files} file(s), ` +
    `${currentResult.findings.length} finding(s)`;
  $("#progress-wrap").hidden = done;
  $("#progress").max = scan.n_files || 1;
  $("#progress").value = scan.scanned_files || 0;
  $("#progress-label").textContent =
    `${scan.scanned_files || 0} of ${scan.n_files} files scanned`;

  const resultKey = JSON.stringify(currentResult);
  if (resultKey === lastRenderedResult) return;
  lastRenderedResult = resultKey;

  renderSummary();
  renderFindings(done);
}

function renderSummary() {
  const summary = $("#summary");
  summary.replaceChildren();

  const addCard = (label, value, className = "") => {
    const card = createElement("div", "stat");
    card.append(
      createElement("span", "muted", label),
      createElement("b", className, value)
    );
    summary.append(card);
  };

  addCard("Detected risk score", `${currentResult.score} / 100 points`);
  ["critical", "high", "medium", "low"].forEach(severity => {
    const label = `${severity[0].toUpperCase()}${severity.slice(1)} severity`;
    addCard(label, currentResult.counts[severity], severity);
  });
}

function renderFindings(done) {
  const list = $("#list");
  list.replaceChildren();
  const findings = currentResult.findings.slice(0, 200);

  findings.forEach((finding, index) => {
    const button = createElement("button", "f");
    const title = createElement("span", "", finding.title);
    title.append(createElement("small", "", `${finding.file} : line ${finding.line}`));
    button.append(title, createElement("span", `b ${finding.severity}`, finding.severity));
    button.addEventListener("click", () => {
      selectedFindingIndex = index;
      showFinding(index);
    });
    list.append(button);
  });

  if (findings.length) {
    selectedFindingIndex = Math.min(selectedFindingIndex, findings.length - 1);
    showFinding(selectedFindingIndex);
    return;
  }

  const message = done
    ? "No issues matched the current rules. This does not establish that the code is secure."
    : "No findings so far; the scan is still in progress.";
  $("#detail").replaceChildren(createElement("p", "", message));
}

function showFinding(index) {
  const finding = currentResult.findings[index];
  const detail = $("#detail");
  detail.replaceChildren();
  document.querySelectorAll("#list .f").forEach((button, buttonIndex) => {
    button.classList.toggle("sel", buttonIndex === index);
  });

  const heading = createElement("div", "row");
  heading.append(
    createElement("span", `b ${finding.severity}`, `${finding.severity} attack severity`),
    createElement("h3", "", finding.title)
  );
  const explainButton = createElement("button", "", "Explain with AI");
  explainButton.addEventListener("click", async () => {
    explainButton.disabled = true;
    try {
      const response = await requestJson("/explain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(finding)
      });
      detail.append(createElement("p", "ai", response.text));
    } catch (error) {
      detail.append(createElement("p", "muted", error.message));
    }
  });

  detail.append(
    heading,
    createElement("p", "muted", `${finding.file} : line ${finding.line} : ${finding.ref}`),
    createElement("h4", "", "Why it matters"),
    createElement("p", "", finding.why),
    createElement("h4", "", "Code"),
    createElement("pre", "", finding.snippet),
    createElement("h4", "", "Suggested fix"),
    createElement("p", "", finding.fix),
    explainButton
  );
}

async function loadHistory() {
  const rows = await requestJson("/scans");
  const tableBody = $("#rows");
  tableBody.replaceChildren();

  rows.forEach(scan => {
    const row = createElement("tr");
    row.dataset.id = scan.id;
    [
      new Date(scan.created * 1000).toLocaleString(),
      scan.n_files,
      scan.status,
      scan.score ?? "-"
    ].forEach(value => row.append(createElement("td", "", value)));

    row.addEventListener("click", async () => {
      try {
        const details = await requestJson(`/scans/${scan.id}`);
        if (details.status === "done") {
          renderResults(details);
          location.hash = "#results";
        }
      } catch (error) {
        $("#msg").textContent = error.message;
      }
    });
    tableBody.append(row);
  });

  if (!rows.length) {
    const row = createElement("tr");
    const cell = createElement("td", "muted", "No scans yet. Run your first scan above.");
    cell.colSpan = 4;
    row.append(cell);
    tableBody.append(row);
  }
}

loadHistory().catch(error => {
  $("#msg").textContent = error.message;
});
