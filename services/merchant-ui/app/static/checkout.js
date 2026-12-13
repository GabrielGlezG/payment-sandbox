(function () {
  "use strict";

  var CATALOG = [
    { id: "saas", name: "Suscripción Sandbox Pro", desc: "Licencia mensual de pruebas ISO 8583 / ISO 20022", usd: 29.0, clp: 27990, checked: true },
    { id: "cert", name: "Pack Certificación CBPR+", desc: "Validación XSD pacs.008 / head.001 / camt.053", usd: 15.0, clp: 14490, checked: true },
    { id: "sla", name: "Add-on Monitoreo SIEM 24/7", desc: "Alertas tempranas ANCI 3h y reglas PCI v4.0.1", usd: 19.0, clp: 18490, checked: false }
  ];

  var vaultOrigin = document.body.dataset.vaultOrigin || "";
  var currency = "CLP";
  var tokenState = null;

  var itemListEl = document.getElementById("item-list");
  var subtotalEl = document.getElementById("subtotal");
  var taxEl = document.getElementById("tax");
  var grandTotalEl = document.getElementById("grand-total");
  var tokenStatusEl = document.getElementById("token-status");
  var payBtn = document.getElementById("pay-btn");
  var receiptEl = document.getElementById("receipt");
  var btnClp = document.getElementById("cur-clp");
  var btnUsd = document.getElementById("cur-usd");

  function fmt(amount) {
    if (currency === "CLP") {
      return "CLP $" + Math.round(amount).toLocaleString("es-CL");
    }
    return "USD $" + amount.toFixed(2);
  }

  function currentSubtotal() {
    var sum = 0;
    CATALOG.forEach(function (item) {
      if (item.checked) {
        sum += currency === "CLP" ? item.clp : item.usd;
      }
    });
    return sum;
  }

  function updateTotals() {
    var sub = currentSubtotal();
    var tax = currency === "CLP" ? Math.round(sub * 0.19) : Number((sub * 0.19).toFixed(2));
    var grand = sub + tax;
    subtotalEl.textContent = fmt(sub);
    taxEl.textContent = fmt(tax);
    grandTotalEl.textContent = fmt(grand);
    payBtn.disabled = !(tokenState && grand > 0);
  }

  function renderCatalog() {
    itemListEl.textContent = "";
    CATALOG.forEach(function (item) {
      var row = document.createElement("label");
      row.className = "item-row";

      var left = document.createElement("div");
      left.className = "item-left";

      var cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = item.checked;
      cb.addEventListener("change", function () {
        item.checked = cb.checked;
        updateTotals();
      });

      var meta = document.createElement("div");
      var nm = document.createElement("div");
      nm.className = "item-name";
      nm.textContent = item.name;
      var ds = document.createElement("div");
      ds.className = "item-desc";
      ds.textContent = item.desc;
      meta.appendChild(nm);
      meta.appendChild(ds);

      left.appendChild(cb);
      left.appendChild(meta);

      var price = document.createElement("div");
      price.className = "item-price";
      price.textContent = fmt(currency === "CLP" ? item.clp : item.usd);

      row.appendChild(left);
      row.appendChild(price);
      itemListEl.appendChild(row);
    });
    updateTotals();
  }

  function setCurrency(nextCur) {
    currency = nextCur;
    btnClp.classList.toggle("active", currency === "CLP");
    btnUsd.classList.toggle("active", currency === "USD");
    renderCatalog();
  }

  btnClp.addEventListener("click", function () { setCurrency("CLP"); });
  btnUsd.addEventListener("click", function () { setCurrency("USD"); });

  function renderReceipt(data) {
    var status = String(data.status || "ERROR").toUpperCase();
    var approved = status === "APPROVED";
    var de39 = data.de39 || (approved ? "00" : status === "DECLINED" ? "51" : "96");

    receiptEl.className = "receipt " + (approved ? "approved" : "declined");
    receiptEl.textContent = "";

    var head = document.createElement("div");
    head.className = "receipt-head";
    var title = document.createElement("div");
    title.className = "receipt-title";
    title.textContent = approved ? "Pago Aprobado" : "Pago No Aprobado (" + status + ")";
    var badge = document.createElement("span");
    badge.className = "badge " + (approved ? "badge-ok" : "");
    badge.textContent = "DE 39 = " + de39;
    head.appendChild(title);
    head.appendChild(badge);
    receiptEl.appendChild(head);

    var grid = document.createElement("div");
    grid.className = "receipt-grid";
    var fields = [
      ["Order ID", data.order_id || "-"],
      ["Token (Sin PAN)", data.token || "-"],
      ["Últimos 4", data.last4 ? "**** " + data.last4 : "-"],
      ["Monto", data.amount ? fmt(Number(data.amount)) : "-"],
      ["UETR (UUID v4)", data.uetr || "-"],
      ["Código Respuesta (DE 39)", de39 + " (" + status + ")"]
    ];
    fields.forEach(function (pair) {
      var kv = document.createElement("div");
      kv.className = "kv";
      var k = document.createElement("div");
      k.className = "kv-k";
      k.textContent = pair[0];
      var v = document.createElement("div");
      v.className = "kv-v";
      v.textContent = String(pair[1]);
      kv.appendChild(k);
      kv.appendChild(v);
      grid.appendChild(kv);
    });
    receiptEl.appendChild(grid);
  }

  window.addEventListener("message", function (event) {
    if (vaultOrigin && event.origin !== vaultOrigin) {
      return;
    }
    var msg = event.data;
    if (!msg || msg.type !== "VAULT_TOKEN_CREATED" || !msg.token) {
      return;
    }
    tokenState = {
      token: msg.token,
      last4: msg.last4,
      exp_month: parseInt(msg.exp_month, 10) || 12,
      exp_year: parseInt(msg.exp_year, 10) || 2030
    };
    tokenStatusEl.className = "token-pill ready";
    tokenStatusEl.textContent = "Token recibido: " + tokenState.token + " (**** " + tokenState.last4 + ")";
    updateTotals();
  });

  payBtn.addEventListener("click", async function () {
    if (!tokenState) {
      return;
    }
    var town = (document.getElementById("town").value || "").trim();
    var country = (document.getElementById("country").value || "").trim().toUpperCase();
    if (!town || country.length !== 2) {
      tokenStatusEl.className = "token-pill";
      tokenStatusEl.textContent = "CBPR+: ingresa Ciudad (<TwnNm>) y País ISO-2 (<Ctry>) válidos.";
      return;
    }

    var sub = currentSubtotal();
    var tax = currency === "CLP" ? Math.round(sub * 0.19) : Number((sub * 0.19).toFixed(2));
    var total = sub + tax;

    payBtn.disabled = true;
    payBtn.textContent = "Procesando vía ISO 20022 / ISO 8583...";
    try {
      var resp = await fetch("/api/checkout", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          token: tokenState.token,
          last4: tokenState.last4,
          exp_month: tokenState.exp_month,
          exp_year: tokenState.exp_year,
          amount: total,
          currency: currency,
          town_name: town,
          country: country
        })
      });
      var data = await resp.json();
      renderReceipt(data);
      receiptEl.scrollIntoView({ behavior: "smooth", block: "nearest" });
    } catch (_err) {
      renderReceipt({ status: "ORCHESTRATOR_UNAVAILABLE", de39: "91" });
    } finally {
      payBtn.textContent = "Pagar con token";
      updateTotals();
    }
  });

  renderCatalog();
})();
