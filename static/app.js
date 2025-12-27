console.log("✅ app.js loaded")

function safeGetCanvas(id) {
  const el = document.getElementById(id)
  return el ? el.getContext("2d") : null
}

function renderChart(type, canvasId, labels, values, labelName) {
  if (typeof window.Chart === "undefined") {
    console.warn("❌ Chart.js non chargé (CDN bloqué).")
    return
  }
  const ctx = safeGetCanvas(canvasId)
  if (!ctx) return

  new window.Chart(ctx, {
    type,
    data: {
      labels,
      datasets: [
        {
          label: labelName,
          data: values,
          backgroundColor: type === "line" ? "rgba(37, 99, 235, 0.2)" : "rgba(37, 99, 235, 0.7)",
          borderColor: "rgba(37, 99, 235, 1)",
          borderWidth: 2,
          tension: 0.4,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: true,
      plugins: {
        legend: {
          display: true,
          position: "top",
        },
      },
      scales:
        type === "bar" || type === "line"
          ? {
              y: {
                beginAtZero: true,
              },
            }
          : {},
    },
  })
}

async function fetchStats() {
  try {
    const res = await fetch("/api/stats")
    const data = await res.json()

    renderChart(
      "line",
      "trendChart",
      (data.trend || []).map((x) => x.day),
      (data.trend || []).map((x) => x.count),
      "Détections",
    )

    renderChart(
      "bar",
      "domainsChart",
      (data.top_domains || []).map((x) => x.domain),
      (data.top_domains || []).map((x) => x.count),
      "Top domaines",
    )

    renderChart(
      "bar",
      "urlsChart",
      (data.top_urls || []).map((x) => x.url.substring(0, 30) + "..."),
      (data.top_urls || []).map((x) => x.count),
      "Top URLs",
    )

    renderChart(
      "line",
      "weeklyChart",
      (data.weekly || []).map((x) => x.week),
      (data.weekly || []).map((x) => x.count),
      "Par semaine",
    )
  } catch (e) {
    console.warn("Erreur chargement stats:", e)
  }
}

async function loadStatsSummary() {
  try {
    const res = await fetch("/api/stats")
    const data = await res.json()

    // Calculate totals by classification from history
    const historyRes = await fetch("/history")
    const historyText = await historyRes.text()

    // Simple parsing - count occurrences in the HTML
    const phishingCount = (historyText.match(/badge phishing/g) || []).length
    const malwareCount = (historyText.match(/badge malware/g) || []).length
    const spamCount = (historyText.match(/badge spam/g) || []).length
    const legitimateCount = (historyText.match(/badge legitimate/g) || []).length

    const totalPhishing = document.getElementById("totalPhishing")
    const totalMalware = document.getElementById("totalMalware")
    const totalSpam = document.getElementById("totalSpam")
    const totalLegitimate = document.getElementById("totalLegitimate")

    if (totalPhishing) totalPhishing.textContent = phishingCount
    if (totalMalware) totalMalware.textContent = malwareCount
    if (totalSpam) totalSpam.textContent = spamCount
    if (totalLegitimate) totalLegitimate.textContent = legitimateCount
  } catch (e) {
    console.warn("Erreur chargement summary:", e)
  }
}

function setBadge(cls) {
  const badge = document.getElementById("badgeClass")
  if (!badge) return
  badge.textContent = cls || "—"
  badge.className = "badge " + (cls ? cls.toLowerCase() : "")
}

function renderRisks(risks) {
  const ul = document.getElementById("risksList")
  if (!ul) return
  ul.innerHTML = ""

  // Update protocol dropdowns
  const spfSelect = document.getElementById("spfSelect")
  const dkimSelect = document.getElementById("dkimSelect")
  const dmarcSelect = document.getElementById("dmarcSelect")

  if (spfSelect) spfSelect.value = risks.spf_validation || "UNKNOWN"
  if (dkimSelect) dkimSelect.value = risks.dkim_validation || "UNKNOWN"
  if (dmarcSelect) dmarcSelect.value = risks.dmarc_validation || "UNKNOWN"

  const items = [
    ["SPF", risks.spf_validation],
    ["DKIM", risks.dkim_validation],
    ["DMARC", risks.dmarc_validation],
    ["Domaine usurpé", risks.spoofed_domain ? "OUI" : "NON"],
    ["URLs suspectes", String(risks.url_count || 0)],
    ["Urgence détectée", risks.urgency_detected ? "OUI" : "NON"],
    ["Demande credentials", risks.credentials_request ? "OUI" : "NON"],
    ["Indice malware", risks.malware_hint ? "OUI" : "NON"],
    ["Indice spam", risks.spam_hint ? "OUI" : "NON"],
    ["Score mots suspects", String(risks.suspicious_score || 0)],
  ]

  for (const [k, v] of items) {
    const li = document.createElement("li")
    li.innerHTML = `<span>${k}</span><b>${v ?? "—"}</b>`
    ul.appendChild(li)
  }
}

function renderUrls(urls) {
  const ul = document.getElementById("urlsList")
  if (!ul) return
  ul.innerHTML = ""

  if (!urls || urls.length === 0) {
    const li = document.createElement("li")
    li.textContent = "Aucune URL détectée"
    li.style.color = "#6b7280"
    ul.appendChild(li)
    return
  }
  ;(urls || []).forEach((u) => {
    const li = document.createElement("li")
    li.textContent = u
    ul.appendChild(li)
  })
}

function renderDetailedReport(result) {
  const reportSection = document.getElementById("reportSection")
  if (!reportSection) return

  const { classification, confidence, from_email, from_domain, subject, risks, urls } = result

  // Update the 4 indices
  const indicePhishing = document.getElementById("indicePhishing")
  const indiceLegitimate = document.getElementById("indiceLegitimate")
  const indiceMalware = document.getElementById("indiceMalware")
  const indiceSpam = document.getElementById("indiceSpam")

  if (indicePhishing) indicePhishing.textContent = (result.phishing_score || 0) + "%"
  if (indiceLegitimate) indiceLegitimate.textContent = (result.legitimate_score || 0) + "%"
  if (indiceMalware) indiceMalware.textContent = (result.malware_score || 0) + "%"
  if (indiceSpam) indiceSpam.textContent = (result.spam_score || 0) + "%"

  // Determine recommendation and action
  let recommendation = ""
  let action = ""
  let color = "#10b981"

  if (classification === "PHISHING") {
    recommendation = "NE PAS CLIQUER sur les liens"
    action = "Placer en quarantaine et signaler"
    color = "#ef4444"
  } else if (classification === "MALWARE") {
    recommendation = "NE PAS OUVRIR les pièces jointes"
    action = "Bloquer et analyser avec antivirus"
    color = "#dc2626"
  } else if (classification === "SPAM") {
    recommendation = "Ignorer ce message"
    action = "Marquer comme spam"
    color = "#f59e0b"
  } else {
    recommendation = "Message légitime - Aucune action requise"
    action = "Autoriser"
    color = "#10b981"
  }

  const risksDetected = []
  if (risks.spf_validation === "FAIL") risksDetected.push("⚠ SPF validation : FAILED")
  if (risks.dkim_validation === "FAIL") risksDetected.push("⚠ DKIM validation : FAILED")
  if (risks.dmarc_validation === "FAIL") risksDetected.push("⚠ DMARC validation : FAILED")
  if (risks.spoofed_domain) risksDetected.push("⚠ Domaine usurpé (bank)")
  if (risks.url_count > 0) risksDetected.push(`⚠ URL suspectes (${risks.url_count})`)
  if (risks.urgency_detected) risksDetected.push("⚠ Urgence psychologique détectée")
  if (risks.credentials_request) risksDetected.push("⚠ Demande credentials")

  reportSection.innerHTML = `
    <div style="border: 2px solid ${color}; border-radius: 10px; padding: 20px; background: white;">
      <h3 style="margin-top: 0; color: ${color};">📧 Email Analysis Report</h3>
      
      <div style="display: grid; gap: 15px; margin-bottom: 20px;">
        <div style="padding: 10px; background: #f9fafb; border-radius: 6px;">
          <strong>From:</strong> ${from_email || "—"}
        </div>
        <div style="padding: 10px; background: #f9fafb; border-radius: 6px;">
          <strong>Subject:</strong> ${subject || "—"}
        </div>
        <div style="padding: 10px; background: #f9fafb; border-radius: 6px;">
          <strong>Date:</strong> ${new Date().toLocaleDateString("fr-FR")}
        </div>
      </div>

      <div style="padding: 15px; background: ${color}15; border-left: 4px solid ${color}; border-radius: 6px; margin-bottom: 20px;">
        <h4 style="margin: 0 0 10px 0;">CLASSIFICATION : 🚨 ${classification}</h4>
        <p style="margin: 0; font-size: 18px;"><strong>Confiance : ${confidence}%</strong></p>
      </div>

      ${
        risksDetected.length > 0
          ? `
        <div style="margin-bottom: 20px;">
          <h4>RISQUES DÉTECTÉS :</h4>
          <ul style="margin: 10px 0; padding-left: 20px;">
            ${risksDetected.map((r) => `<li style="margin: 5px 0;">${r}</li>`).join("")}
          </ul>
        </div>
      `
          : '<p style="color: #10b981;">✅ Aucun risque majeur détecté</p>'
      }

      <div style="padding: 15px; background: #fff3cd; border-radius: 6px; margin-bottom: 15px;">
        <h4 style="margin: 0 0 10px 0;">RECOMMANDATION :</h4>
        <p style="margin: 0; font-weight: 600;">${recommendation}</p>
      </div>

      <div style="padding: 15px; background: #f0f0f0; border-radius: 6px;">
        <h4 style="margin: 0 0 10px 0;">ACTION :</h4>
        <p style="margin: 0; font-weight: 600;">${action}</p>
      </div>
    </div>
  `
}

async function analyzeRaw(raw) {
  const status = document.getElementById("status")
  if (status) status.textContent = "⏳ Analyse en cours..."

  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ raw }),
    })

    const data = await res.json()
    if (!data.ok) {
      if (status) status.textContent = "❌ Erreur: " + data.error
      return
    }

    if (status) status.textContent = "✅ Analyse terminée avec succès!"

    const r = data.result
    setBadge(r.classification)

    document.getElementById("confidence").textContent = (r.confidence ?? "—") + "%"
    document.getElementById("fromEmail").textContent = r.from_email || "—"
    document.getElementById("fromDomain").textContent = r.from_domain || "—"
    document.getElementById("subject").textContent = r.subject || "—"

    renderRisks(r.risks || {})
    renderUrls(r.urls || [])
    renderDetailedReport(r)
  } catch (e) {
    if (status) status.textContent = "❌ Erreur de connexion: " + e.message
    console.error("Erreur analyse:", e)
  }
}

async function analyzeFile(file) {
  const status = document.getElementById("status")
  if (status) status.textContent = "⏳ Upload + analyse en cours..."

  try {
    const form = new FormData()
    form.append("file", file)

    const res = await fetch("/api/analyze", { method: "POST", body: form })
    const data = await res.json()

    if (!data.ok) {
      if (status) status.textContent = "❌ Erreur: " + data.error
      return
    }

    if (status) status.textContent = "✅ Fichier analysé avec succès!"

    const r = data.result
    setBadge(r.classification)
    document.getElementById("confidence").textContent = (r.confidence ?? "—") + "%"
    document.getElementById("fromEmail").textContent = r.from_email || "—"
    document.getElementById("fromDomain").textContent = r.from_domain || "—"
    document.getElementById("subject").textContent = r.subject || "—"
    renderRisks(r.risks || {})
    renderUrls(r.urls || [])
    renderDetailedReport(r)
  } catch (e) {
    if (status) status.textContent = "❌ Erreur de connexion: " + e.message
    console.error("Erreur upload:", e)
  }
}

function setupTabs() {
  const btns = document.querySelectorAll(".tabbtn")
  btns.forEach((b) =>
    b.addEventListener("click", () => {
      btns.forEach((x) => x.classList.remove("active"))
      b.classList.add("active")
      document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"))
      const tab = document.getElementById(b.dataset.tab)
      if (tab) tab.classList.add("active")
    }),
  )
}

function recalculateWithProtocols() {
  const spfValue = document.getElementById("spfSelect")?.value || "UNKNOWN"
  const dkimValue = document.getElementById("dkimSelect")?.value || "UNKNOWN"
  const dmarcValue = document.getElementById("dmarcSelect")?.value || "UNKNOWN"

  console.log("[v0] Protocol changed:", { spfValue, dkimValue, dmarcValue })

  // Get current result from the page
  const currentConfidence = Number.parseFloat(document.getElementById("confidence")?.textContent) || 0
  const currentClassification = document.getElementById("badgeClass")?.textContent || "—"

  if (currentClassification === "—") {
    console.log("[v0] No analysis yet, skipping recalculation")
    return
  }

  // Adjust confidence based on protocols
  let adjustedConfidence = currentConfidence
  let protocolPenalty = 0

  if (spfValue === "FAIL") protocolPenalty += 15
  if (dkimValue === "FAIL") protocolPenalty += 15
  if (dmarcValue === "FAIL") protocolPenalty += 10

  if (spfValue === "PASS") protocolPenalty -= 10
  if (dkimValue === "PASS") protocolPenalty -= 10
  if (dmarcValue === "PASS") protocolPenalty -= 5

  adjustedConfidence = Math.max(0, Math.min(100, currentConfidence + protocolPenalty))

  console.log("[v0] Adjusted confidence:", adjustedConfidence, "penalty:", protocolPenalty)

  // Determine new classification based on adjusted confidence
  let newClassification = currentClassification
  if (protocolPenalty > 20) {
    newClassification = "PHISHING"
  } else if (protocolPenalty < -15) {
    newClassification = "LEGITIMATE"
  }

  // Update display
  document.getElementById("confidence").textContent = adjustedConfidence.toFixed(2) + "%"
  setBadge(newClassification)

  // Update indices based on new classification
  updateIndices(newClassification, adjustedConfidence)
}

function updateIndices(classification, confidence) {
  const indicePhishing = document.getElementById("indicePhishing")
  const indiceLegitimate = document.getElementById("indiceLegitimate")
  const indiceMalware = document.getElementById("indiceMalware")
  const indiceSpam = document.getElementById("indiceSpam")

  if (classification === "PHISHING") {
    if (indicePhishing) indicePhishing.textContent = confidence.toFixed(0) + "%"
    if (indiceLegitimate) indiceLegitimate.textContent = (100 - confidence).toFixed(0) + "%"
    if (indiceMalware) indiceMalware.textContent = "0%"
    if (indiceSpam) indiceSpam.textContent = "0%"
  } else if (classification === "LEGITIMATE") {
    if (indicePhishing) indicePhishing.textContent = (100 - confidence).toFixed(0) + "%"
    if (indiceLegitimate) indiceLegitimate.textContent = confidence.toFixed(0) + "%"
    if (indiceMalware) indiceMalware.textContent = "0%"
    if (indiceSpam) indiceSpam.textContent = "0%"
  } else if (classification === "MALWARE") {
    if (indicePhishing) indicePhishing.textContent = "0%"
    if (indiceLegitimate) indiceLegitimate.textContent = (100 - confidence).toFixed(0) + "%"
    if (indiceMalware) indiceMalware.textContent = confidence.toFixed(0) + "%"
    if (indiceSpam) indiceSpam.textContent = "0%"
  } else if (classification === "SPAM") {
    if (indicePhishing) indicePhishing.textContent = "0%"
    if (indiceLegitimate) indiceLegitimate.textContent = (100 - confidence).toFixed(0) + "%"
    if (indiceMalware) indiceMalware.textContent = "0%"
    if (indiceSpam) indiceSpam.textContent = confidence.toFixed(0) + "%"
  }
}

window.addEventListener("DOMContentLoaded", () => {
  console.log("🚀 DOM chargé, initialisation...")

  setupTabs()

  const analyzeTextBtn = document.getElementById("analyzeTextBtn")
  if (analyzeTextBtn) {
    analyzeTextBtn.addEventListener("click", () => {
      const rawText = document.getElementById("rawText").value || ""
      if (!rawText.trim()) {
        alert("Veuillez entrer du texte à analyser")
        return
      }
      analyzeRaw(rawText)
    })
  }

  const analyzeFileBtn = document.getElementById("analyzeFileBtn")
  if (analyzeFileBtn) {
    analyzeFileBtn.addEventListener("click", () => {
      const f = document.getElementById("fileInput").files[0]
      if (f) {
        analyzeFile(f)
      } else {
        alert("Veuillez sélectionner un fichier")
      }
    })
  }

  const spfSelect = document.getElementById("spfSelect")
  const dkimSelect = document.getElementById("dkimSelect")
  const dmarcSelect = document.getElementById("dmarcSelect")

  if (spfSelect) {
    spfSelect.addEventListener("change", recalculateWithProtocols)
  }
  if (dkimSelect) {
    dkimSelect.addEventListener("change", recalculateWithProtocols)
  }
  if (dmarcSelect) {
    dmarcSelect.addEventListener("change", recalculateWithProtocols)
  }

  // Load stats if on statistics page
  if (document.getElementById("trendChart")) {
    fetchStats()
    loadStatsSummary()
  }
})
