(function () {
  "use strict";

  var STORAGE_KEY = "ps_merchant_orders";
  var tbody = document.getElementById("orders-tbody");
  var totalSalesEl = document.getElementById("kpi-sales");
  var approvedCountEl = document.getElementById("kpi-approved");
  var settledEl = document.getElementById("kpi-settled");

  function mapStatus(raw) {
    var st = String(raw || "").toUpperCase();
    if (st === "APPROVED") { return { label: "Aprobado", cls: "badge-ok", settle: "Abono programado (T+1)" }; }
    if (st === "REVERSED") { return { label: "Revertido", cls: "badge-warn", settle: "Reversado — sin abono" }; }
    return { label: "Rechazado", cls: "badge-err", settle: "Sin abono" };
  }

  function formatMoney(amount, cur) {
    if (cur === "CLP") { return "$" + Math.round(Number(amount || 0)).toLocaleString("es-CL") + " CLP"; }
    return "US$" + Number(amount || 0).toFixed(2);
  }

  function render() {
    var orders = [];
    try {
      orders = JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]");
    } catch (_e) {
      orders = [];
    }

    var approved = 0;
    tbody.textContent = "";

    if (!orders.length) {
      var tr = document.createElement("tr");
      var td = document.createElement("td");
      td.colSpan = 7;
      td.textContent = "Aún no hay ventas registradas en esta sesión. Realiza un pago en el Checkout para verla reflejada aquí.";
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      orders.forEach(function (o) {
        var meta = mapStatus(o.status);
        if (o.status === "APPROVED") { approved += 1; }
        var tr = document.createElement("tr");

        var dt = o.created_at ? new Date(o.created_at).toLocaleString("es-CL") : "—";
        var cells = [
          { text: dt, cls: "mono" },
          { text: o.order_id || "—", cls: "mono" },
          { badge: meta.label, cls: meta.cls },
          { text: o.token || "—", cls: "mono" },
          { text: o.last4 ? "•••• " + o.last4 : "—", cls: "mono" },
          { text: formatMoney(o.amount, o.currency), cls: "mono" },
          { text: meta.settle, cls: "" }
        ];
        cells.forEach(function (c) {
          var td = document.createElement("td");
          if (c.badge) {
            var span = document.createElement("span");
            span.className = "badge " + c.cls;
            span.textContent = c.badge;
            td.appendChild(span);
          } else {
            if (c.cls) { td.className = c.cls; }
            td.textContent = c.text;
          }
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
    }

    totalSalesEl.textContent = String(orders.length);
    approvedCountEl.textContent = String(approved);
    settledEl.textContent = approved > 0 ? "En proceso (T+1)" : "Al día";
  }

  render();
})();
