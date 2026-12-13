(function () {
  "use strict";

  var SAMPLE_XML = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<Envelope xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.04">',
    '  <AppHdr><MsgDefIdr>pacs.008.001.13</MsgDefIdr><BizMsgIdr>PS-20261213-0001</BizMsgIdr></AppHdr>',
    '  <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.13">',
    '    <FIToFICstmrCdtTrf>',
    '      <CdtTrfTxInf>',
    '        <PmtId><UETR>c6123043-2c31-41c4-9611-252c34e16f45</UETR></PmtId>',
    '        <IntrBkSttlmAmt Ccy="USD">33.00</IntrBkSttlmAmt>',
    '        <Dbtr><PstlAdr><TwnNm>Santiago</TwnNm><Ctry>CL</Ctry></PstlAdr></Dbtr>',
    '        <DbtrAcct><Id><Othr><Id>tok_v1_450ea6b7a65118fad38a74ff</Id></Othr></Id></DbtrAcct>',
    '      </CdtTrfTxInf>',
    '    </FIToFICstmrCdtTrf>',
    '  </Document>',
    '</Envelope>'
  ].join("\n");

  var DE39_GLOSSARY = {
    "00": "00 - Approved",
    "51": "51 - Insufficient Funds",
    "63": "63 - Security Violation / MAC Error",
    "91": "91 - Issuer Timeout",
    "96": "96 - System Malfunction"
  };

  var SWITCH_ROWS = [
    { stan: "100001", rrn: "261000018684", uetr: "c6123043-2c31-41c4-9611-252c34e16f45", mti: "0200 / 0420", ttype: "multi_use (Card on File)", pg: "REVERSED", de39: "91" },
    { stan: "100002", rrn: "261000023233", uetr: "fe9661e9-a666-479e-b0d3-33ca184ea160", mti: "0200 / 0210", ttype: "single_use", pg: "AUTHORIZED", de39: "00" },
    { stan: "900101", rrn: "634712900101", uetr: "—", mti: "0200 / 0210", ttype: "single_use", pg: "ERROR", de39: "63" }
  ];

  var DE_FIELDS = [
    { de: 2, name: "PAN (Tokenizado en logs)", fmt: "n LLVAR (16)", val: "411111******1111", desc: "Destokenizado solo dentro de CDE (mTLS :8444). Enmascarado fuera del HSM." },
    { de: 3, name: "Processing Code", fmt: "n 6", val: "000000", desc: "Compra estándar de bienes/servicios." },
    { de: 4, name: "Amount, Transaction", fmt: "n 12", val: "000000003300", desc: "Monto en unidades menores (33.00 USD). Protegido por MAC DE 64." },
    { de: 11, name: "STAN", fmt: "n 6", val: "100001", desc: "Systems Trace Audit Number. Preservado idéntico en reverso 0420/0430." },
    { de: 37, name: "RRN", fmt: "an 12", val: "261000018684", desc: "Retrieval Reference Number. Preservado idéntico en reverso 0420/0430." },
    { de: 39, name: "Response Code", fmt: "an 2", val: "00 - Approved", desc: "00 Approved, 51 Insufficient Funds, 63 MAC/Security, 91 Timeout, 96 System." },
    { de: 48, name: "Additional Data (UETR)", fmt: "ans LLLVAR", val: "UETR=c6123043-2c31-41c4-9611-252c34e16f45", desc: "Propaga UETR UUID v4 hacia issuer-simulator y PostgreSQL issuer-db." },
    { de: 64, name: "MAC (64-bit)", fmt: "b 8 bytes", val: "A9F3C1047E2B88D1", desc: "HMAC-SHA256 truncado a 64 bits calculado por token-vault-hsm (TR-31 M3).", mac: true }
  ];

  function setupTabs() {
    var btns = document.querySelectorAll(".tab-btn");
    var panes = document.querySelectorAll(".tab-pane");
    btns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var target = btn.dataset.tab;
        btns.forEach(function (b) { b.classList.toggle("active", b === btn); });
        panes.forEach(function (p) { p.classList.toggle("hidden", p.id !== target); });
      });
    });
  }

  function renderSwitchTable() {
    var tbody = document.getElementById("switch-tbody");
    if (!tbody) { return; }
    tbody.textContent = "";
    SWITCH_ROWS.forEach(function (r) {
      var tr = document.createElement("tr");
      var cells = [
        { text: r.stan, cls: "mono" },
        { text: r.rrn, cls: "mono" },
        { text: r.uetr, cls: "mono" },
        { text: r.mti, cls: "mono" },
        { text: r.ttype || "single_use", cls: "mono" },
        { text: r.pg, cls: r.pg === "AUTHORIZED" ? "sev-INFO" : r.pg === "REVERSED" ? "sev-HIGH" : "sev-CRITICAL" },
        { text: DE39_GLOSSARY[r.de39] || r.de39, cls: "mono" }
      ];
      cells.forEach(function (c) {
        var td = document.createElement("td");
        td.className = c.cls;
        td.textContent = c.text;
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
  }

  function renderHighlightedXml(container, xmlText) {
    container.textContent = "";
    xmlText.split("\n").forEach(function (line, i, arr) {
      var m = line.match(/^(\s*)(<\/?[A-Za-z0-9:._-]+[^>]*>)([^<]*)(<\/[A-Za-z0-9:._-]+>)?$/);
      if (m) {
        container.appendChild(document.createTextNode(m[1]));
        var o = document.createElement("span"); o.className = "xml-tag"; o.textContent = m[2];
        container.appendChild(o);
        if (m[3]) {
          var v = document.createElement("span"); v.className = "xml-val"; v.textContent = m[3];
          container.appendChild(v);
        }
        if (m[4]) {
          var cl = document.createElement("span"); cl.className = "xml-tag"; cl.textContent = m[4];
          container.appendChild(cl);
        }
      } else {
        var t = document.createElement("span"); t.className = "xml-tag"; t.textContent = line;
        container.appendChild(t);
      }
      if (i < arr.length - 1) { container.appendChild(document.createTextNode("\n")); }
    });
  }

  function renderDeInspector() {
    var chipsEl = document.getElementById("de-chips");
    var detailEl = document.getElementById("de-detail");
    if (!chipsEl || !detailEl) { return; }
    chipsEl.textContent = "";
    function selectField(field, btn) {
      chipsEl.querySelectorAll(".de-chip").forEach(function (el) { el.classList.remove("active"); });
      btn.classList.add("active");
      detailEl.textContent = "";
      var t = document.createElement("div"); t.className = "de-detail-title";
      t.textContent = "DE " + field.de + " — " + field.name + " [" + field.fmt + "]";
      var v = document.createElement("div"); v.textContent = "Valor: " + field.val;
      var d = document.createElement("div"); d.textContent = field.desc;
      detailEl.appendChild(t); detailEl.appendChild(v); detailEl.appendChild(d);
    }
    DE_FIELDS.forEach(function (field, idx) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "de-chip" + (field.mac ? " mac" : "");
      btn.textContent = "DE " + field.de;
      btn.addEventListener("click", function () { selectField(field, btn); });
      chipsEl.appendChild(btn);
      if (idx === 0) { selectField(field, btn); }
    });
  }

  async function loadSummary() {
    try {
      var resp = await fetch("/api/summary", { credentials: "same-origin" });
      if (!resp.ok) { return; }
      var data = await resp.json();
      var alerts = data.alerts || [];
      var anci = data.anci_report || {};
      var approval = data.approval_rate != null ? Number(data.approval_rate) : 100.0;

      document.getElementById("kpi-approval").textContent = approval + "%";
      document.getElementById("kpi-latency").textContent = (data.switch_latency_ms || 24) + " ms";
      document.getElementById("kpi-alerts").textContent = String(data.alerts_count || alerts.length);
      document.getElementById("kpi-tx").textContent = String(data.total_events || 0);
      document.getElementById("echo-time").textContent = new Date().toISOString().slice(11, 19) + " UTC";

      var fill = document.getElementById("ratio-fill");
      var ratioLbl = document.getElementById("ratio-label");
      if (fill && ratioLbl) {
        fill.style.width = Math.max(0, Math.min(100, approval)) + "%";
        ratioLbl.textContent = "Aprobadas: " + approval + "% | Rechazos/Errores DE 39: " + (100 - approval).toFixed(1) + "%";
      }

      var anciPill = document.getElementById("anci-pill");
      if (anci.status === "EARLY_WARNING_REQUIRED") {
        anciPill.className = "pill pill-crit";
        anciPill.textContent = "ANCI 3h: ALERTA ACTIVA (" + (anci.incident_count || 0) + ")";
      } else {
        anciPill.className = "pill pill-ok";
        anciPill.textContent = "ANCI 3h: SIN INCIDENTES";
      }

      var tbody = document.getElementById("alerts-tbody");
      tbody.textContent = "";
      alerts.slice().reverse().forEach(function (a) {
        var tr = document.createElement("tr");
        [
          { text: a.created_at_utc || "—", cls: "mono" },
          { text: a.rule_id || "—", cls: "mono" },
          { text: a.severity || "—", cls: "sev-" + (a.severity || "INFO") },
          { text: a.source_service || "—", cls: "mono" },
          { text: a.title || "—", cls: "" }
        ].forEach(function (c) {
          var td = document.createElement("td");
          if (c.cls) { td.className = c.cls; }
          td.textContent = c.text;
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
    } catch (_err) {
      // ignore transient errors
    }
  }

  function setupLabActions() {
    var out = document.getElementById("lab-output");
    document.querySelectorAll("[data-lab]").forEach(function (btn) {
      btn.addEventListener("click", async function () {
        var action = btn.dataset.lab;
        out.textContent = "Ejecutando simulación '" + action + "'...";
        try {
          var resp = await fetch("/api/lab/" + action, { method: "POST", credentials: "same-origin" });
          var data = await resp.json();
          out.textContent = "Resultado: " + JSON.stringify(data);
          loadSummary();
        } catch (_e) {
          out.textContent = "Error ejecutando simulación.";
        }
      });
    });

    var anciBtn = document.getElementById("btn-anci-preview");
    var anciBox = document.getElementById("anci-preview");
    if (anciBtn && anciBox) {
      anciBtn.addEventListener("click", async function () {
        var resp = await fetch("/api/anci-report", { credentials: "same-origin" });
        if (!resp.ok) { return; }
        var md = await resp.text();
        anciBox.textContent = md;
        var blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
        var url = URL.createObjectURL(blob);
        var a = document.createElement("a");
        a.href = url;
        a.download = "alerta-temprana-anci-3h.md";
        a.click();
        URL.revokeObjectURL(url);
      });
    }
  }

  setupTabs();
  renderSwitchTable();
  var xmlBox = document.getElementById("xml-inspector");
  if (xmlBox) {
    renderHighlightedXml(xmlBox, SAMPLE_XML);
    renderDeInspector();
    loadSummary();
    setupLabActions();
    var refreshBtn = document.getElementById("btn-refresh");
    if (refreshBtn) { refreshBtn.addEventListener("click", loadSummary); }
  }
})();
