/**
 * app.js — PhishGuard Frontend Logic
 * Handles URL analysis, result rendering, and chatbot interaction.
 */

const API_BASE = "http://localhost:5000/api";

// ─── State ───────────────────────────────────────────────────────
let currentUrl = "";

// ─── DOM References ──────────────────────────────────────────────
const scanForm       = document.getElementById("scanForm");
const urlInput       = document.getElementById("urlInput");
const scanBtn        = document.getElementById("scanBtn");
const btnSpinner     = document.getElementById("btnSpinner");
const resultsPanel   = document.getElementById("resultsPanel");
const errorBanner    = document.getElementById("errorBanner");
const errorText      = document.getElementById("errorText");

// Verdict elements
const verdictCard    = document.getElementById("verdictCard");
const verdictIcon    = document.getElementById("verdictIcon");
const verdictLabel   = document.getElementById("verdictLabel");
const verdictUrl     = document.getElementById("verdictUrl");
const riskBadge      = document.getElementById("riskBadge");
const confidenceText = document.getElementById("confidenceText");
const confidenceBar  = document.getElementById("confidenceBar");


// Stats
const statHttps      = document.getElementById("stat-https");
const statIp         = document.getElementById("stat-ip");
const statKeywords   = document.getElementById("stat-keywords");
const statSubdomains = document.getElementById("stat-subdomains");
// Signals & recommendations
const signalsTitle       = document.getElementById("signalsTitle");
const explanationSummary = document.getElementById("explanationSummary");
const signalsList        = document.getElementById("signalsList");
const recoList           = document.getElementById("recoList");

// Features grid
const featuresGrid = document.getElementById("featuresGrid");

// Chat elements
const chatForm     = document.getElementById("chatForm");
const chatInput    = document.getElementById("chatInput");
const chatSendBtn  = document.getElementById("chatSendBtn");
const chatMessages = document.getElementById("chatMessages");
const suggestedQs  = document.querySelectorAll(".sq-chip");


// ════════════════════════════════════════════════════════════════
// SCAN FORM — Submit handler
// ════════════════════════════════════════════════════════════════

scanForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const url = urlInput.value.trim();
  if (!url) {
    showError("Please enter a URL to analyze.");
    return;
  }
  await analyzeUrl(url);
});


// ── Example chips ────────────────────────────────────────────────
document.querySelectorAll(".example-chip").forEach(chip => {
  chip.addEventListener("click", () => {
    urlInput.value = chip.dataset.url;
    urlInput.focus();
    analyzeUrl(chip.dataset.url);
  });
});


// ════════════════════════════════════════════════════════════════
// ANALYZE URL
// ════════════════════════════════════════════════════════════════

async function analyzeUrl(url) {
  // Reset UI
  hideError();
  setLoading(true);
  resultsPanel.hidden = true;

  currentUrl = url;

  try {
    const response = await fetch(`${API_BASE}/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });

    if (!response.ok) {
      const err = await response.json();
      throw new Error(err.error || `Server error: ${response.status}`);
    }

    const data = await response.json();
    renderResults(data);

    // Clear chat on new scan
    chatMessages.innerHTML = "";
    chatInput.value = "";

    // Show a welcome bot message in chat
    appendBotMessage(
      `I've analyzed **\`${url}\`**.\n\n` +
      (data.is_phishing
        ? `🔴 **Verdict: PHISHING** (${(data.confidence * 100).toFixed(1)}% confidence)\n\nI found **${data.explanation.high_severity_count} high-severity** and **${data.explanation.medium_severity_count} medium-severity** warning signals. Feel free to ask me anything about this URL!`
        : `✅ **Verdict: SAFE** (${(data.confidence * 100).toFixed(1)}% confidence)\n\nNo major phishing signals detected. Ask me anything about online safety or this URL!`)
    );

  } catch (err) {
    let msg = err.message;
    if (err.message.includes("Failed to fetch") || err.message.includes("NetworkError")) {
      msg = "Cannot reach the backend server. Make sure the Flask server is running on port 5000.";
    }
    showError(msg);
  } finally {
    setLoading(false);
  }
}


// ════════════════════════════════════════════════════════════════
// RENDER RESULTS
// ════════════════════════════════════════════════════════════════

function renderResults(data) {
  const { url, is_phishing, confidence, risk_level, features, explanation } = data;

  // ── Verdict Card ──
  verdictCard.className = `verdict-card ${is_phishing ? "phishing" : "safe"}`;
  verdictIcon.textContent   = is_phishing ? "🔴" : "✅";
  verdictLabel.textContent  = is_phishing ? "Phishing Detected" : "URL is Safe";
  verdictLabel.className    = `verdict-label ${is_phishing ? "phishing" : "safe"}`;
  verdictUrl.textContent    = url;

  // Risk badge
  riskBadge.textContent = risk_level + " Risk";
  riskBadge.className   = `verdict-risk-badge risk-${risk_level.toLowerCase()}`;

  // Confidence bar
  const pct = Math.round(confidence * 100);
  confidenceText.textContent = `${pct}%`;
  requestAnimationFrame(() => {
    confidenceBar.style.width = `${pct}%`;
    confidenceBar.className   = `confidence-bar-fill ${is_phishing ? "phishing" : "safe"}`;
  });

  // ── Quick Stats ──
  renderStat(statHttps,     statHttps,     features.is_https,             features.is_https ? "Yes" : "No",           features.is_https ? "flag-good" : "flag-bad");
  renderStat(statIp,        statIp,        features.has_ip,               features.has_ip   ? "Yes" : "No",           features.has_ip   ? "flag-bad" : "flag-good");
  renderStat(statKeywords,  statKeywords,  features.suspicious_keyword_count, features.suspicious_keyword_count, features.suspicious_keyword_count > 0 ? "flag-bad" : "flag-good");
  renderStat(statSubdomains,statSubdomains,features.num_subdomains,        features.num_subdomains,                   features.num_subdomains >= 3 ? "flag-bad" : "stat-num");

  // ── Signals ──
  signalsTitle.textContent = is_phishing
    ? `⚠️ Why This URL is Suspicious (${explanation.danger_signals.length} signals found)`
    : `✅ Why This URL Appears Safe`;

  explanationSummary.textContent = explanation.summary;

  signalsList.innerHTML = "";

  const signals = is_phishing
    ? explanation.danger_signals
    : [...explanation.safe_signals, ...explanation.danger_signals];

  if (signals.length === 0) {
    signalsList.innerHTML = `<p style="color:var(--clr-text-muted);font-size:0.85rem;">No specific signals to display.</p>`;
  } else {
    signals.forEach(s => {
      const div = document.createElement("div");
      div.className = `signal-item ${s.severity}`;
      div.innerHTML = `
        <div class="signal-title">${s.signal}</div>
        <div class="signal-detail">${s.detail}</div>
      `;
      signalsList.appendChild(div);
    });
  }

  // ── Recommendations ──
  recoList.innerHTML = "";
  explanation.recommendations.forEach(r => {
    const li = document.createElement("li");
    li.textContent = r;
    recoList.appendChild(li);
  });

  // ── Features Grid ──
  renderFeaturesGrid(features);

  // Show results
  resultsPanel.hidden = false;
  resultsPanel.scrollIntoView({ behavior: "smooth", block: "start" });
}


function renderStat(containerEl, el, value, display, flagClass) {
  const valueEl = containerEl.querySelector(".stat-value");

  if (!valueEl) {
    console.error("Missing .stat-value inside:", containerEl);
    return;
  }

  valueEl.textContent = display;
  valueEl.className = `stat-value ${flagClass}`;
}


function renderFeaturesGrid(features) {
  featuresGrid.innerHTML = "";

  const FEATURE_LABELS = {
    url_length:               "URL Length",
    hostname_length:          "Hostname Length",
    num_dots:                 "Dot Count",
    num_hyphens:              "Hyphen Count",
    num_underscores:          "Underscore Count",
    num_slashes:              "Slash Count",
    num_question_marks:       "Question Marks",
    num_ampersands:           "Ampersands (&)",
    num_at:                   "@ Symbols",
    num_equals:               "Equals Signs (=)",
    num_digits:               "Digit Count",
    digit_ratio:              "Digit/Letter Ratio",
    has_ip:                   "Has IP Address",
    is_https:                 "Uses HTTPS",
    num_subdomains:           "Subdomain Count",
    domain_length:            "Domain Length",
    domain_entropy:           "Domain Entropy",
    subdomain_entropy:        "Subdomain Entropy",
    has_suspicious_keyword:   "Has Alarm Keyword",
    suspicious_keyword_count: "Alarm Keyword Count",
    keyword_in_domain:        "Keyword in Domain",
    is_shortener:             "URL Shortener",
    has_port:                 "Non-Standard Port",
    has_double_slash:         "Double Slash in Path",
    has_hex:                  "Hex Encoding",
    suspicious_tld:           "Suspicious TLD",
    safe_tld:                 "Safe TLD",
    is_known_brand:           "Known Brand Domain",
    brand_in_subdomain:       "Brand in Subdomain",
    brand_in_path:            "Brand in Path",
    query_length:             "Query String Length",
    num_query_params:         "Query Param Count",
    path_length:              "Path Length",
    has_fragment:             "Has Fragment (#)",
    hyphen_in_domain:         "Hyphen in Domain",
    multi_hyphen_domain:      "Multiple Hyphens",
    digit_in_domain:          "Digit in Domain",
  };

  // Features that are "bad" when true (1)
  const BAD_WHEN_TRUE  = new Set([
    "has_ip", "has_suspicious_keyword", "keyword_in_domain", "is_shortener",
    "has_port", "has_double_slash", "has_hex", "suspicious_tld",
    "brand_in_subdomain", "num_at", "hyphen_in_domain", "multi_hyphen_domain",
    "digit_in_domain",
  ]);
  // Features that are "good" when true (1)
  const GOOD_WHEN_TRUE = new Set(["is_https", "safe_tld", "is_known_brand"]);

  Object.entries(features).forEach(([key, value]) => {
    const label = FEATURE_LABELS[key] || key;
    let displayVal, flagClass = "";

    if (typeof value === "number") {
      if (Number.isInteger(value) && value <= 1 && BAD_WHEN_TRUE.has(key)) {
        displayVal = value === 1 ? "Yes" : "No";
        flagClass  = value === 1 ? "flag-bad" : "flag-good";
      } else if (Number.isInteger(value) && value <= 1 && GOOD_WHEN_TRUE.has(key)) {
        displayVal = value === 1 ? "Yes" : "No";
        flagClass  = value === 1 ? "flag-good" : "flag-bad";
      } else {
        displayVal = typeof value === "number" && !Number.isInteger(value)
          ? value.toFixed(3)
          : value;
      }
    } else {
      displayVal = value;
    }

    const chip = document.createElement("div");
    chip.className = "feature-chip";
    chip.innerHTML = `
      <span class="feature-name">${label}</span>
      <span class="feature-value ${flagClass}">${displayVal}</span>
    `;
    featuresGrid.appendChild(chip);
  });
}


// ════════════════════════════════════════════════════════════════
// CHAT
// ════════════════════════════════════════════════════════════════

chatForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = chatInput.value.trim();
  if (!msg) return;
  await sendChatMessage(msg);
});

// Suggested question chips
suggestedQs.forEach(chip => {
  chip.addEventListener("click", () => {
    const q = chip.dataset.q;
    chatInput.value = q;
    sendChatMessage(q);
  });
});


async function sendChatMessage(message) {
  if (!currentUrl) {
    appendBotMessage("Please analyze a URL first before asking questions! 😊");
    return;
  }

  // Show user bubble
  appendUserMessage(message);
  chatInput.value = "";
  chatSendBtn.disabled = true;

  // Show typing indicator
  const typingEl = appendTypingIndicator();

  try {
    const response = await fetch(`${API_BASE}/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: currentUrl, message }),
    });

    if (!response.ok) throw new Error("Chat request failed");

    const data = await response.json();
    typingEl.remove();
    appendBotMessage(data.reply);

  } catch (err) {
    typingEl.remove();
    appendBotMessage("Sorry, I couldn't reach the server. Make sure the backend is running.");
  } finally {
    chatSendBtn.disabled = false;
    chatInput.focus();
  }
}


function appendUserMessage(text) {
  const div = document.createElement("div");
  div.className = "chat-bubble user";
  div.textContent = text;
  chatMessages.appendChild(div);
  scrollChat();
}


function appendBotMessage(markdown) {
  const div = document.createElement("div");
  div.className = "chat-bubble bot";
  div.innerHTML = markdownToHtml(markdown);
  chatMessages.appendChild(div);
  scrollChat();
  return div;
}


function appendTypingIndicator() {
  const div = document.createElement("div");
  div.className = "chat-typing";
  div.textContent = "AI is thinking…";
  chatMessages.appendChild(div);
  scrollChat();
  return div;
}


function scrollChat() {
  chatMessages.scrollTop = chatMessages.scrollHeight;
}


// ── Lightweight markdown renderer ────────────────────────────────
function markdownToHtml(md) {
  let html = md
    // Escape HTML first to prevent XSS
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    // Headings
    .replace(/^## (.+)$/gm, "<h2>$1</h2>")
    .replace(/^# (.+)$/gm, "<h2>$1</h2>")
    // Bold
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    // Italic
    .replace(/\*(.+?)\*/g, "<em>$1</em>")
    // Inline code
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    // Tables (basic — row by row)
    .replace(/\|(.+)\|\n\|[-| ]+\|\n((?:\|.+\|\n?)*)/g, (match, header, rows) => {
      const heads = header.split("|").filter(s => s.trim()).map(s => `<th>${s.trim()}</th>`).join("");
      const rowsHtml = rows.trim().split("\n").map(row => {
        const cells = row.split("|").filter(s => s.trim()).map(s => `<td>${s.trim()}</td>`).join("");
        return `<tr>${cells}</tr>`;
      }).join("");
      return `<table><thead><tr>${heads}</tr></thead><tbody>${rowsHtml}</tbody></table>`;
    })
    // Unordered list items
    .replace(/^- (.+)$/gm, "<li>$1</li>")
    .replace(/(<li>.*<\/li>)/gs, "<ul>$1</ul>")
    // Numbered list items
    .replace(/^\d+\. (.+)$/gm, "<li>$1</li>")
    // Links
    .replace(/\[([^\]]+)\]\((https?:\/\/[^\)]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>')
    // Bare https URLs (not already in anchor)
    .replace(/(?<![">])(https?:\/\/[^\s<"]+)/g, '<a href="$1" target="_blank" rel="noopener">$1</a>')
    // Double newlines → paragraph break
    .replace(/\n\n/g, "<br><br>")
    // Single newlines
    .replace(/\n/g, "<br>");

  return html;
}


// ════════════════════════════════════════════════════════════════
// UTILITIES
// ════════════════════════════════════════════════════════════════

function setLoading(isLoading) {
  scanBtn.disabled     = isLoading;
  btnSpinner.hidden    = !isLoading;
  document.querySelector(".btn-text").textContent = isLoading ? "Analyzing…" : "Analyze URL";
}

function showError(msg) {
  errorText.textContent = msg;
  errorBanner.hidden    = false;
  errorBanner.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function hideError() {
  errorBanner.hidden = true;
}
