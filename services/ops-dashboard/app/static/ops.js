(function () {
  "use strict";

  var SAMPLE_XML = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<Envelope xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.04">',
    '  <AppHdr>',
    '    <MsgDefIdr>pacs.008.001.13</MsgDefIdr>',
    '    <BizMsgIdr>PS-20261213-0001</BizMsgIdr>',
    '  </AppHdr>',
    '  <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.13">',
    '    <FIToFICstmrCdtTrf>',
    '      <CdtTrfTxInf>',
    '        <PmtId>',
    '          <UETR>c6123043-2c31-41c4-9611-252c34e16f45</UETR>',
    '        </PmtId>',
    '        <IntrBkSttlmAmt Ccy="USD">33.00</IntrBkSttlmAmt>',
    '        <Dbtr>',
    '          <PstlAdr><TwnNm>Santiago</TwnNm><Ctry>CL</Ctry></PstlAdr>',
    '        </Dbtr>',
    '        <DbtrAcct><Id><Othr><Id>tok_v1_450ea6b7a65118fad38a74ff</Id></Othr></Id></DbtrAcct>',
    '      </CdtTrfTxInf>',
    '    </FIToFICstmrCdtTrf>',
    '  </Document>',
    '</Envelope>'
  ].join("\n");

  var DE_FIELDS = [
    { de: 2, name: "PAN (Tokenizado en logs)", fmt: "n LLVAR (16)", val: "411111******1111", desc: "Destokenizado únicamente dentro de CDE (mTLS :8444). Enmascarado fuera del HSM." },
    { de: 3, name: "Processing Code", fmt: "n 6", val: "000000", desc: "Compra estándar de bienes/servicios." },
    { de: 4, name: "Amount, Transaction", fmt: "n 12", val: "000000003300", desc: "Monto en unidades menores (33.00 USD). Protegido por MAC DE 64." },
    { de: 11, name: "STAN", fmt: "n 6", val: "100001", desc: "Systems Trace Audit Number. Preservado idéntico en reverso 0420/0430." },
    { de: 37, name: "RRN", fmt: "an 12", val: "261000018684", desc: "Retrieval Reference Number. Preservado idéntico en reverso 0420/0430." },
    { de: 39, name: "Response Code", fmt: "an 2", val: "00", desc: "00=Aprobado/Reversado, 51=Fondos insuficientes, 96=Error MAC/Sistema." },
    { de: 48, name: "Additional Data (UETR)", fmt: "ans LLLVAR", val: "UETR=c6123043-2c31-41c4-9611-252c34e16f45", desc: "Propaga UETR UUID v4 hacia issuer-simulator y PostgreSQL issuer-db." },
    { de: 64, name: "MAC (64-bit)", fmt: "b 8 bytes", val: "A9F3C1047E2B88D1", desc: "HMAC-SHA256 truncado a 64 bits calculado por token-vault-hsm (llave TR-31 M3).", mac: true }
  ];

  function renderHighlightedXml(container, xmlText) {
    container.textContent = "";
    var lines = xmlText.split("\n");
    lines.forEach(function (line, i) {
      var match = line.match(/^(\s*)(<\/?[A-Za-z0-9:._-]+[^>]*>)([^<]*)(<\/[A-Za-z0-9:._-]+>)?$/);
      if (match) {
        container.appendChild(document.createTextNode(match[1]));
        var open = document.createElement("span");
        open.className = "xml-tag";
        open.textContent = match[2];
        container.appendChild(open);
        if (match[3]) {
          var val = document.createElement("span");
          val.className = "xml-val";
          val.textContent = match[3];
          container.appendChild(val);
        }
        if (match[4]) {
          var close = document.createElement("span");
          close.className = "xml-tag";
          close.textContent = match[4];
          container.appendChild(close);
        }
      } else {
        var tagOnly = document.createElement("span");
        tagOnly.className = "xml-tag";
        tagOnly.textContent = line;
        container.appendChild(tagOnly);
      }
      if (i < lines.length - 1) {
        container.appendChild(document.createTextNode("\n"));
      }
    });
  }

  function renderDeInspector() {
    var chipsEl = document.getElementById("de-chips");
    var detailEl = document.getElementById("de-detail");
    chipsEl.textContent = "";

    function selectField(field, btn) {
      var all = chipsEl.querySelectorAll(".de-chip");
      all.forEach(function (el) { el.classList.remove("active"); });
      btn.classList.add("active");
      detailEl.textContent = "";
      var t = document.createElement("div");
      t.className = "de-detail-title";
      t.textContent = "DE " + field.de + " — " + field.name + " [" + field.fmt + "]";
      var v = document.createElement("div");
      v.textContent = "Valor: " + field.val;
      var d = document.createElement("div");
      d.textContent = field.desc;
      detailEl.appendChild(t);
      detailEl.appendChild(v);
      detailEl.appendChild(d);
    }

    DE_FIELDS.forEach(function (field, idx) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "de-chip" + (field.mac ? " mac" : "");
      btn.textContent = "DE " + field.de;
      btn.addEventListener("click", function () { selectField(field, btn); });
      chipsEl.appendChild(btn);
      if (idx === 0) {
        selectField(field, btn);
      }
    });
  }

  async function loadSummary() {
    try {
      var resp = await fetch("/api/summary", { credentials: "same-origin" });
      if (!resp.ok) {
        return;
      }
      var data = await resp.json();
      var alerts = data.alerts || [];
      var anci = data.anci_report || {};
      var approval = data.approval_rate != null ? data.approval_rate + "%" : "N/A";
      var latency = data.switch_latency_ms != null ? data.switch_latency_ms + " ms" : "~24 ms";

      document.getElementById("kpi-approval").textContent = approval;
      document.getElementById("kpi-latency").textContent = latency;
      document.getElementById("kpi-alerts").textContent = String(data.alerts_count || alerts.length);
      document.getElementById("kpi-tx").textContent = String(data.total_events || 0);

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
        var cells = [
          { text: a.created_at_utc || "-", cls: "mono" },
          { text: a.rule_id || "-", cls: "mono" },
          { text: a.severity || "-", cls: "sev-" + (a.severity || "INFO") },
          { text: a.source_service || "-", cls: "mono" },
          { text: a.title || "-", cls: "" }
        ];
        cells.forEach(function (c) {
          var td = document.createElement("td");
          if (c.cls) { td.className = c.cls; }
          td.textContent = c.text;
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
    } catch (_err) {
      // ignore transient network errors
    }
  }

  var xmlBox = document.getElementById("xml-inspector");
  if (xmlBox) {
    renderHighlightedXml(xmlBox, SAMPLE_XML);
    renderDeInspector();
    loadSummary();
    var refreshBtn = document.getElementById("btn-refresh");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", loadSummary);
    }
  }
})();
