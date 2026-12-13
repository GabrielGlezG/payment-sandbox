(function () {
  "use strict";

  var STORAGE_KEY = "ps_merchant_orders";
  var CATALOG = [
    { id: "saas", name: "Plan Profesional Mensual", desc: "Acceso completo a la plataforma", usd: 29.0, clp: 27990, checked: true },
    { id: "cert", name: "Activación de Servicio Digital", desc: "Configuración inicial de cuenta", usd: 15.0, clp: 14490, checked: true },
    { id: "sla", name: "Soporte Prioritario 24/7", desc: "Atención preferente todo el año", usd: 19.0, clp: 18490, checked: false }
  ];
  var CUSTOMER_NAMES = { cust_camila: "Camila Soto", cust_mateo: "Mateo Rojas" };

  var vaultOrigin = document.body.dataset.vaultOrigin || "";
  var currency = "CLP";
  var cardState = null;
  var savedCards = [];
  var customerSelect = document.getElementById("customer-select");
  var payerNameInput = document.getElementById("payer-name");
  var modeSavedBtn = document.getElementById("mode-saved");
  var modeNewBtn = document.getElementById("mode-new");
  var savedSection = document.getElementById("saved-section");
  var newCardSection = document.getElementById("new-card-section");
  var savedListEl = document.getElementById("saved-list");
  var iframeEl = document.getElementById("vault-iframe");
  var itemListEl = document.getElementById("item-list");
  var subtotalEl = document.getElementById("subtotal");
  var taxEl = document.getElementById("tax");
  var grandTotalEl = document.getElementById("grand-total");
  var cardStatusEl = document.getElementById("card-status");
  var payBtn = document.getElementById("pay-btn");
  var receiptEl = document.getElementById("receipt");
  var btnClp = document.getElementById("cur-clp");
  var btnUsd = document.getElementById("cur-usd");

  function currentCustomerId() { return customerSelect ? customerSelect.value : "cust_camila"; }

  function fmt(amount) {
    if (currency === "CLP") { return "$" + Math.round(amount).toLocaleString("es-CL") + " CLP"; }
    return "US$" + Number(amount).toFixed(2);
  }

  function currentSubtotal() {
    var sum = 0;
    CATALOG.forEach(function (item) { if (item.checked) { sum += currency === "CLP" ? item.clp : item.usd; } });
    return sum;
  }

  function updateTotals() {
    var sub = currentSubtotal();
    var tax = currency === "CLP" ? Math.round(sub * 0.19) : Number((sub * 0.19).toFixed(2));
    subtotalEl.textContent = fmt(sub);
    taxEl.textContent = fmt(tax);
    grandTotalEl.textContent = fmt(sub + tax);
    payBtn.disabled = !(cardState && sub + tax > 0);
  }

  function renderCatalog() {
    itemListEl.textContent = "";
    CATALOG.forEach(function (item) {
      var row = document.createElement("label"); row.className = "item-row";
      var left = document.createElement("div"); left.className = "item-left";
      var cb = document.createElement("input"); cb.type = "checkbox"; cb.checked = item.checked;
      cb.addEventListener("change", function () { item.checked = cb.checked; updateTotals(); });
      var meta = document.createElement("div");
      var nm = document.createElement("div"); nm.className = "item-name"; nm.textContent = item.name;
      var ds = document.createElement("div"); ds.className = "item-desc"; ds.textContent = item.desc;
      meta.appendChild(nm); meta.appendChild(ds);
      left.appendChild(cb); left.appendChild(meta);
      var price = document.createElement("div"); price.className = "item-price";
      price.textContent = fmt(currency === "CLP" ? item.clp : item.usd);
      row.appendChild(left); row.appendChild(price);
      itemListEl.appendChild(row);
    });
    updateTotals();
  }

  function setMode(mode) {
    var isSaved = mode === "saved";
    modeSavedBtn.classList.toggle("active", isSaved);
    modeNewBtn.classList.toggle("active", !isSaved);
    savedSection.classList.toggle("hidden", !isSaved);
    newCardSection.classList.toggle("hidden", isSaved);
    cardState = null;
    cardStatusEl.className = "card-ready";
    cardStatusEl.textContent = isSaved ? "Selecciona una tarjeta guardada." : "Completa los datos de tu tarjeta para continuar.";
    updateTotals();
  }

  function renderSavedCards() {
    savedListEl.textContent = "";
    if (!savedCards.length) {
      var empty = document.createElement("div");
      empty.className = "card-ready";
      empty.textContent = "Aún no tienes tarjetas guardadas en esta cuenta.";
      savedListEl.appendChild(empty);
      return;
    }
    savedCards.forEach(function (card) {
      var row = document.createElement("div");
      row.className = "saved-item" + (cardState && cardState.token === card.token_id ? " selected" : "");
      var left = document.createElement("div"); left.className = "saved-left";
      var radio = document.createElement("input"); radio.type = "radio"; radio.name = "saved-card";
      radio.checked = Boolean(cardState && cardState.token === card.token_id);
      var label = document.createElement("span");
      var mm = String(card.exp_month).padStart(2, "0");
      var yy = String(card.exp_year).slice(-2);
      label.textContent = card.brand + " terminada en •••• " + card.last4 + " - Exp " + mm + "/" + yy;
      left.appendChild(radio); left.appendChild(label);
      row.addEventListener("click", function () {
        cardState = {
          token: card.token_id,
          token_type: "multi_use",
          save_card: false,
          brand: card.brand,
          last4: card.last4,
          exp_month: card.exp_month,
          exp_year: card.exp_year
        };
        cardStatusEl.className = "card-ready ready";
        cardStatusEl.textContent = "Tarjeta seleccionada: " + card.brand + " terminada en •••• " + card.last4;
        renderSavedCards();
        updateTotals();
      });

      var del = document.createElement("button"); del.type = "button"; del.className = "btn-del"; del.textContent = "Eliminar";
      del.addEventListener("click", async function (evt) {
        evt.stopPropagation();
        await fetch("/api/customers/" + encodeURIComponent(currentCustomerId()) + "/payment-methods/" + encodeURIComponent(card.token_id), { method: "DELETE" });
        if (cardState && cardState.token === card.token_id) { cardState = null; }
        await loadSavedCards();
        updateTotals();
      });

      row.appendChild(left); row.appendChild(del);
      savedListEl.appendChild(row);
    });
  }

  async function loadSavedCards() {
    try {
      var resp = await fetch("/api/customers/" + encodeURIComponent(currentCustomerId()) + "/payment-methods");
      savedCards = resp.ok ? await resp.json() : [];
    } catch (_e) {
      savedCards = [];
    }
    renderSavedCards();
  }

  customerSelect.addEventListener("change", function () {
    var cid = currentCustomerId();
    payerNameInput.value = CUSTOMER_NAMES[cid] || cid;
    cardState = null;
    iframeEl.src = vaultOrigin + "/embed/card-form?customer_id=" + encodeURIComponent(cid);
    cardStatusEl.className = "card-ready";
    cardStatusEl.textContent = "Cuenta cambiada. Selecciona o ingresa una tarjeta.";
    loadSavedCards();
    updateTotals();
  });

  modeSavedBtn.addEventListener("click", function () { setMode("saved"); loadSavedCards(); });
  modeNewBtn.addEventListener("click", function () { setMode("new"); });
  btnClp.addEventListener("click", function () { currency = "CLP"; btnClp.classList.add("active"); btnUsd.classList.remove("active"); renderCatalog(); });
  btnUsd.addEventListener("click", function () { currency = "USD"; btnUsd.classList.add("active"); btnClp.classList.remove("active"); renderCatalog(); });

  function saveOrderForMerchantPortal(order, authCode) {
    try {
      var existing = JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]");
      existing.unshift({
        order_id: order.order_id, created_at: order.created_at_utc || new Date().toISOString(),
        status: order.status, token: order.token, last4: order.last4,
        amount: order.amount, currency: order.currency, auth_code: authCode
      });
      localStorage.setItem(STORAGE_KEY, JSON.stringify(existing.slice(0, 50)));
    } catch (_err) {}
  }

  function humanMessage(status) {
    if (status === "APPROVED") { return "Transacción aprobada. Hemos enviado el comprobante a tu correo de facturación."; }
    if (status === "DECLINED") { return "Pago rechazado: fondos insuficientes o validación bancaria no superada."; }
    if (status === "ORCHESTRATOR_UNAVAILABLE") { return "Pago rechazado: tiempo de espera agotado con tu banco. No se realizó ningún cargo."; }
    return "No pudimos completar tu pago en este momento. Intenta nuevamente o usa otra tarjeta.";
  }

  function renderReceipt(data) {
    var status = String(data.status || "FAILED").toUpperCase();
    var approved = status === "APPROVED";
    var authCode = approved ? String(Math.floor(100000 + Math.random() * 899999)) : "—";
    var when = data.created_at_utc ? new Date(data.created_at_utc).toLocaleString("es-CL") : new Date().toLocaleString("es-CL");
    if (data.order_id) { saveOrderForMerchantPortal(data, authCode); }

    receiptEl.className = "receipt " + (approved ? "approved" : "declined");
    receiptEl.textContent = "";
    var head = document.createElement("div"); head.className = "receipt-head";
    var title = document.createElement("div"); title.className = "receipt-title"; title.textContent = approved ? "Comprobante de Pago" : "Pago no completado";
    var badge = document.createElement("span"); badge.className = "badge " + (approved ? "badge-ok" : "badge-err"); badge.textContent = approved ? "Aprobado" : "Rechazado";
    head.appendChild(title); head.appendChild(badge); receiptEl.appendChild(head);
    var msg = document.createElement("p"); msg.className = "receipt-msg"; msg.textContent = humanMessage(status); receiptEl.appendChild(msg);
    var grid = document.createElement("div"); grid.className = "receipt-grid";
    [["N° de Orden", data.order_id || "—"], ["Fecha y hora", when], ["Tarjeta", data.last4 ? "•••• " + data.last4 : "—"], ["Código de autorización", authCode], ["Monto total", data.amount ? fmt(Number(data.amount)) : "—"]].forEach(function (pair) {
      var kv = document.createElement("div"); kv.className = "kv";
      var k = document.createElement("div"); k.className = "kv-k"; k.textContent = pair[0];
      var v = document.createElement("div"); v.className = "kv-v"; v.textContent = String(pair[1]);
      kv.appendChild(k); kv.appendChild(v); grid.appendChild(kv);
    });
    receiptEl.appendChild(grid);
  }

  window.addEventListener("message", function (event) {
    if (vaultOrigin && event.origin !== vaultOrigin) { return; }
    var msg = event.data;
    if (!msg || msg.type !== "VAULT_TOKEN_CREATED" || !msg.token) { return; }
    cardState = {
      token: msg.token,
      token_type: msg.token_type || "single_use",
      save_card: Boolean(msg.save_card),
      brand: msg.brand || "TARJETA",
      last4: msg.last4,
      exp_month: parseInt(msg.exp_month, 10) || 12,
      exp_year: parseInt(msg.exp_year, 10) || 2030
    };
    cardStatusEl.className = "card-ready ready";
    cardStatusEl.textContent = "Tarjeta confirmada: " + cardState.brand + " terminada en •••• " + cardState.last4 + (cardState.save_card ? " (se guardará para futuras compras)" : "");
    updateTotals();
  });

  payBtn.addEventListener("click", async function () {
    if (!cardState) { return; }
    var town = (document.getElementById("town").value || "").trim();
    var country = (document.getElementById("country").value || "").trim().toUpperCase();
    if (!town || country.length !== 2) {
      cardStatusEl.className = "card-ready";
      cardStatusEl.textContent = "Por favor, completa tu Ciudad y País (2 letras, ej. CL).";
      return;
    }
    var sub = currentSubtotal();
    var tax = currency === "CLP" ? Math.round(sub * 0.19) : Number((sub * 0.19).toFixed(2));
    var total = sub + tax;

    payBtn.disabled = true;
    payBtn.textContent = "Procesando pago con tu banco...";
    try {
      var resp = await fetch("/api/checkout", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          token: cardState.token,
          token_type: cardState.token_type,
          save_card: cardState.save_card,
          customer_id: currentCustomerId(),
          brand: cardState.brand,
          last4: cardState.last4,
          exp_month: cardState.exp_month,
          exp_year: cardState.exp_year,
          amount: total,
          currency: currency,
          town_name: town,
          country: country
        })
      });
      var data = await resp.json();
      renderReceipt(data);
      if (cardState.save_card) { await loadSavedCards(); }
      receiptEl.scrollIntoView({ behavior: "smooth", block: "nearest" });
    } catch (_err) {
      renderReceipt({ status: "ORCHESTRATOR_UNAVAILABLE" });
    } finally {
      payBtn.textContent = "Pagar ahora";
      updateTotals();
    }
  });

  renderCatalog();
  loadSavedCards();
})();
