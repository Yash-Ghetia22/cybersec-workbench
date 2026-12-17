import {
  analyzePassword,
  generateSecurePassword,
  generatePassphrase
} from "./core/password.js";
import { auditJwt, verifyJwtHmac, SAMPLE_JWTS } from "./core/jwt.js";
import {
  digestText,
  hmacSha256,
  identifyHash,
  transformEncoding
} from "./core/crypto.js";
import {
  analyzeLogs,
  exportFindingsCsv,
  SAMPLE_ATTACK_LOG
} from "./core/logs.js";
import { auditSecurityHeaders, SAMPLE_HEADERS } from "./core/headers.js";
import { STUDY_DECK } from "./core/study.js";

function clearEl(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function createFindingCard(severity, title, detail) {
  const card = document.createElement("div");
  card.className = `finding-item sev-${severity}`;
  const t = document.createElement("div");
  t.className = "finding-title";
  t.textContent = title;
  const d = document.createElement("div");
  d.className = "finding-detail";
  d.textContent = detail;
  card.append(t, d);
  return card;
}

function setBadge(el, severity, text) {
  el.className = `badge badge-${severity}`;
  el.textContent = text;
}

function downloadBlob(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// ---------- Navigation Tabs ----------
const navButtons = document.querySelectorAll("#nav-tabs .nav-item");
navButtons.forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = btn.dataset.tab;
    navButtons.forEach((b) => {
      const active = b.dataset.tab === target;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", String(active));
    });
    document.querySelectorAll(".panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `panel-${target}`);
    });
  });
});

// ---------- 1. Password Analyzer ----------
const pwInput = document.getElementById("pw-input");
const pwToggleVis = document.getElementById("pw-toggle-vis");
const pwMeterFill = document.getElementById("pw-meter-fill");
const pwRating = document.getElementById("pw-rating");
const pwStats = document.getElementById("pw-stats");
const pwCrackList = document.getElementById("pw-crack-list");
const pwFindings = document.getElementById("pw-findings");

function renderPasswordAnalysis() {
  const res = analyzePassword(pwInput.value);
  const pct = Math.min(100, Math.round((res.effectiveBits / 90) * 100));
  const colorMap = {
    critical: "#ef4444",
    warning: "#f59e0b",
    pass: "#22c55e",
    info: "#38bdf8"
  };

  pwMeterFill.style.width = `${res.empty ? 0 : Math.max(8, pct)}%`;
  pwMeterFill.style.background = colorMap[res.severity] || "#38bdf8";
  setBadge(pwRating, res.severity, res.rating);
  pwStats.textContent = `Length: ${res.length} | Pool: ${res.poolSize} | Shannon: ${res.shannonEntropyBits} bits | Effective: ${res.effectiveBits} bits`;

  clearEl(pwCrackList);
  for (const row of res.crackTimes) {
    const li = document.createElement("li");
    const label = document.createElement("span");
    label.textContent = row.profile;
    const val = document.createElement("strong");
    val.className = "mono";
    val.textContent = row.estimate;
    li.append(label, val);
    pwCrackList.appendChild(li);
  }

  clearEl(pwFindings);
  for (const f of res.findings) {
    pwFindings.appendChild(createFindingCard(f.severity, f.title, f.detail));
  }
  for (const rec of res.recommendations) {
    pwFindings.appendChild(createFindingCard("info", "Recommendation", rec));
  }
}

pwInput.addEventListener("input", renderPasswordAnalysis);
pwToggleVis.addEventListener("click", () => {
  const isHidden = pwInput.type === "password";
  pwInput.type = isHidden ? "text" : "password";
  pwToggleVis.textContent = isHidden ? "Hide" : "Show";
});
document.getElementById("pw-gen-pass").addEventListener("click", () => {
  pwInput.value = generateSecurePassword(18, true);
  pwInput.type = "text";
  pwToggleVis.textContent = "Hide";
  renderPasswordAnalysis();
});
document.getElementById("pw-gen-phrase").addEventListener("click", () => {
  pwInput.value = generatePassphrase(5, "-");
  pwInput.type = "text";
  pwToggleVis.textContent = "Hide";
  renderPasswordAnalysis();
});
renderPasswordAnalysis();

// ---------- 2. JWT Inspector ----------
const jwtInput = document.getElementById("jwt-input");
const jwtSecret = document.getElementById("jwt-secret");
const jwtDecoded = document.getElementById("jwt-decoded");
const jwtFindings = document.getElementById("jwt-findings");
const jwtVerifyStatus = document.getElementById("jwt-verify-status");

function renderJwtAudit() {
  clearEl(jwtVerifyStatus);
  const res = auditJwt(jwtInput.value);
  clearEl(jwtFindings);
  if (!res.validStructure) {
    jwtDecoded.textContent = res.error;
    jwtFindings.appendChild(createFindingCard("info", "Waiting for valid JWT", res.error));
    return;
  }

  jwtDecoded.textContent = JSON.stringify(
    {
      header: res.header,
      payload: res.payload,
      timestamps: res.timestamps
    },
    null,
    2
  );

  for (const f of res.findings) {
    jwtFindings.appendChild(createFindingCard(f.severity, f.title, f.detail));
  }
}

jwtInput.addEventListener("input", renderJwtAudit);
document.querySelectorAll("[data-jwt-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    jwtInput.value = SAMPLE_JWTS[btn.dataset.jwtSample] || "";
    renderJwtAudit();
  });
});
document.getElementById("jwt-verify-btn").addEventListener("click", async () => {
  clearEl(jwtVerifyStatus);
  const check = await verifyJwtHmac(jwtInput.value, jwtSecret.value);
  const badge = document.createElement("span");
  setBadge(badge, check.verified ? "pass" : "critical", check.reason);
  jwtVerifyStatus.appendChild(badge);
});
renderJwtAudit();

// ---------- 3. Crypto & Encoding Lab ----------
const cryptoInput = document.getElementById("crypto-input");
const cryptoAlg = document.getElementById("crypto-alg");
const cryptoHmacKey = document.getElementById("crypto-hmac-key");
const cryptoHashOut = document.getElementById("crypto-hash-out");

document.getElementById("crypto-hash-btn").addEventListener("click", async () => {
  const text = cryptoInput.value;
  const alg = cryptoAlg.value;
  const digest = await digestText(text, alg);
  let output = `${alg}:\n${digest}`;
  if (cryptoHmacKey.value) {
    const mac = await hmacSha256(text, cryptoHmacKey.value);
    output += `\n\nHMAC-SHA256:\n${mac}`;
  }
  cryptoHashOut.textContent = output;
});

const hashIdInput = document.getElementById("hash-id-input");
const hashIdOut = document.getElementById("hash-id-out");
hashIdInput.addEventListener("input", () => {
  clearEl(hashIdOut);
  const matches = identifyHash(hashIdInput.value);
  for (const m of matches) {
    hashIdOut.appendChild(createFindingCard(m.severity, m.name, m.security));
  }
});

const encInput = document.getElementById("enc-input");
const encOutput = document.getElementById("enc-output");
const encCodec = document.getElementById("enc-codec");
const encError = document.getElementById("enc-error");

function runCodec(mode) {
  clearEl(encError);
  try {
    encOutput.value = transformEncoding(encInput.value, encCodec.value, mode);
  } catch (err) {
    const badge = document.createElement("span");
    setBadge(badge, "critical", err.message);
    encError.appendChild(badge);
  }
}

document.getElementById("enc-encode-btn").addEventListener("click", () => runCodec("encode"));
document.getElementById("enc-decode-btn").addEventListener("click", () => runCodec("decode"));

// ---------- 4. Log & IOC Analyzer ----------
const logsInput = document.getElementById("logs-input");
const logsSummary = document.getElementById("logs-summary");
const logsFindings = document.getElementById("logs-findings");
let lastLogReport = null;

function renderLogReport() {
  const report = analyzeLogs(logsInput.value);
  lastLogReport = report;
  logsSummary.textContent = JSON.stringify(
    {
      linesProcessed: report.lineCount,
      uniqueIpCount: report.uniqueIps.length,
      topIps: report.topIps.slice(0, 10),
      statusBuckets: report.statusBuckets,
      extractedUrls: report.urls
    },
    null,
    2
  );

  clearEl(logsFindings);
  if (report.findings.length === 0) {
    logsFindings.appendChild(
      createFindingCard("pass", "No known attack patterns matched", "Parsed logs cleanly with zero signature matches.")
    );
    return;
  }

  for (const f of report.findings) {
    logsFindings.appendChild(
      createFindingCard(
        f.severity,
        `[Line ${f.line}] ${f.name} — IP: ${f.ip}`,
        `${f.mitre} | ${f.excerpt}`
      )
    );
  }
}

document.getElementById("logs-sample-btn").addEventListener("click", () => {
  logsInput.value = SAMPLE_ATTACK_LOG;
  renderLogReport();
});
document.getElementById("logs-analyze-btn").addEventListener("click", renderLogReport);
document.getElementById("logs-export-json").addEventListener("click", () => {
  if (!lastLogReport) renderLogReport();
  downloadBlob("ioc-report.json", JSON.stringify(lastLogReport, null, 2), "application/json");
});
document.getElementById("logs-export-csv").addEventListener("click", () => {
  if (!lastLogReport) renderLogReport();
  downloadBlob("ioc-findings.csv", exportFindingsCsv(lastLogReport), "text/csv");
});

// ---------- 5. Headers & CSP Auditor ----------
const headersInput = document.getElementById("headers-input");
const headersGrade = document.getElementById("headers-grade");
const headersResults = document.getElementById("headers-results");

function renderHeadersAudit() {
  const res = auditSecurityHeaders(headersInput.value);
  clearEl(headersResults);
  if (res.empty) {
    setBadge(headersGrade, "info", "Grade: -");
    headersResults.appendChild(createFindingCard("info", "No headers parsed", "Paste HTTP response headers above."));
    return;
  }

  const sev = res.score >= 85 ? "pass" : res.score >= 60 ? "warning" : "critical";
  setBadge(headersGrade, sev, `Grade: ${res.grade} (${res.score}/100)`);
  for (const c of res.checks) {
    headersResults.appendChild(createFindingCard(c.severity, `${c.header} — ${c.status}`, c.detail));
  }
}

document.querySelectorAll("[data-header-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    headersInput.value = SAMPLE_HEADERS[btn.dataset.headerSample] || "";
    renderHeadersAudit();
  });
});
document.getElementById("headers-audit-btn").addEventListener("click", renderHeadersAudit);

// ---------- 6. Study Deck & Quiz ----------
const studyStage = document.getElementById("study-stage");
const studyProgress = document.getElementById("study-progress");
const studyFlipBtn = document.getElementById("study-flip");
const studyModeFlashBtn = document.getElementById("study-mode-flash");
const studyModeQuizBtn = document.getElementById("study-mode-quiz");

let studyIdx = 0;
let studyMode = "flash";
let revealed = false;
let quizScore = Number(localStorage.getItem("secbench_quiz_score") || 0);
let answeredCardIds = new Set();

function renderStudy() {
  const card = STUDY_DECK[studyIdx];
  studyProgress.textContent = `Card ${studyIdx + 1} / ${STUDY_DECK.length} | Session Score: ${quizScore}`;
  studyFlipBtn.style.display = studyMode === "flash" ? "inline-block" : "none";
  studyFlipBtn.textContent = revealed ? "Hide Answer" : "Reveal Answer";

  clearEl(studyStage);
  const topic = document.createElement("div");
  topic.className = "study-topic";
  topic.textContent = card.topic;

  const q = document.createElement("div");
  q.className = "study-question";
  q.textContent = card.question;
  studyStage.append(topic, q);

  if (studyMode === "flash") {
    if (revealed) {
      const ans = document.createElement("div");
      ans.className = "study-answer";
      ans.textContent = card.answer;
      studyStage.appendChild(ans);
    }
    return;
  }

  const list = document.createElement("div");
  list.className = "quiz-choices";
  card.choices.forEach((choiceText, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "quiz-choice";
    btn.textContent = choiceText;
    btn.addEventListener("click", () => {
      if (answeredCardIds.has(card.id)) return;
      answeredCardIds.add(card.id);
      const isRight = idx === card.correctIndex;
      btn.classList.add(isRight ? "correct" : "wrong");
      if (!isRight) {
        list.children[card.correctIndex].classList.add("correct");
      } else {
        quizScore += 1;
        localStorage.setItem("secbench_quiz_score", String(quizScore));
        studyProgress.textContent = `Card ${studyIdx + 1} / ${STUDY_DECK.length} | Session Score: ${quizScore}`;
      }
      const exp = document.createElement("div");
      exp.className = "study-answer mt-sm";
      exp.textContent = card.answer;
      studyStage.appendChild(exp);
    });
    list.appendChild(btn);
  });
  studyStage.appendChild(list);
}

studyModeFlashBtn.addEventListener("click", () => {
  studyMode = "flash";
  revealed = false;
  studyModeFlashBtn.className = "btn btn-primary btn-sm";
  studyModeQuizBtn.className = "btn btn-secondary btn-sm";
  renderStudy();
});

studyModeQuizBtn.addEventListener("click", () => {
  studyMode = "quiz";
  revealed = false;
  studyModeQuizBtn.className = "btn btn-primary btn-sm";
  studyModeFlashBtn.className = "btn btn-secondary btn-sm";
  renderStudy();
});

studyFlipBtn.addEventListener("click", () => {
  revealed = !revealed;
  renderStudy();
});

document.getElementById("study-prev").addEventListener("click", () => {
  studyIdx = (studyIdx - 1 + STUDY_DECK.length) % STUDY_DECK.length;
  revealed = false;
  renderStudy();
});

document.getElementById("study-next").addEventListener("click", () => {
  studyIdx = (studyIdx + 1) % STUDY_DECK.length;
  revealed = false;
  renderStudy();
});

renderStudy();
