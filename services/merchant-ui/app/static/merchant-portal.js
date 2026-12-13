(function () {
  "use strict";

  var tbody = document.getElementById("orders-tbody");
  var totalSalesEl = document.getElementById("kpi-sales");
  var approvedCountEl = document.getElementById("kpi-approved");
  var settledEl = document.getElementById("kpi-settled");
  var FEE_RATE = 0.029;

  function mapStatus(raw) {
    var st = String(raw || "").toUpperCase();
    if (st === "APPROVED") { return { label: "Aprobado", cls: "badge-ok", settle: "Abono programado (T+1)" }; }
    if (st === "REFUNDED") { return { label: "Reembolsado", cls: "badge-warn", settle: "Devolución pacs.004 emitida" }; }
    if (st === "REVERSED") { return { label: "Revertido", cls: "badge-warn", settle: "Reversado — sin abono" }; }
    return { label: "Rechazado", cls: "badge-err", settle: "Sin abono" };
  }

  function formatMoney(amount, cur) {
    if (cur === "CLP") { return "$" + Math.round(Number(amount || 0)).toLocaleString("es-CL") + " CLP"; }
    return "US$" + Number(amount || 0).toFixed(2);
  }

  async function render() {
    var orders = [];
    try {
      var resp = await fetch("/api/orders?limit=100");
      if (resp.ok) { orders = await resp.json(); }
    } catch (_e) {
      orders = [];
    }

    var approved = 0;
    var netClp = 0;
    tbody.textContent = "";

    if (!orders.length) {
      var tr = document.createElement("tr");
      var td = document.createElement("td");
      td.colSpan = 9;
      td.textContent = "Aún no hay ventas persistidas en merchant_orders.db.";
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      orders.forEach(function (o) {
        var meta = mapStatus(o.status);
        var amt = Number(o.amount || 0);
        var fee = o.status === "APPROVED" ? amt * FEE_RATE : 0;
        var net = o.status === "APPROVED" ? amt - fee : 0;
        if (o.status === "APPROVED") {
          approved += 1;
          netClp += net;
        }
        var tr = document.createElement("tr");
        var dt = o.created_at_utc ? new Date(o.created_at_utc).toLocaleString("es-CL") : "—";
        var cells = [
          { text: dt, cls: "mono" },
          { text: o.order_id || "—", cls: "mono" },
          { badge: meta.label, cls: meta.cls },
          { text: o.token || "—", cls: "mono" },
          { text: o.last4 ? "•••• " + o.last4 : "—", cls: "mono" },
          { text: formatMoney(amt, o.currency), cls: "mono" },
          { text: formatMoney(fee, o.currency) + " / " + formatMoney(net, o.currency), cls: "mono" },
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

        var actionTd = document.createElement("td");
        if (o.status === "APPROVED") {
          var btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn-del";
          btn.textContent = "Reembolsar";
          btn.addEventListener("click", async function () {
            btn.disabled = true;
            btn.textContent = "Enviando...";
            try {
              var rr = await fetch("/api/orders/" + encodeURIComponent(o.order_id) + "/refund", { method: "POST" });
              if (!rr.ok) {
                btn.textContent = "Error";
                btn.disabled = false;
                return;
              }
              await render();
            } catch (_err) {
              btn.textContent = "Error";
              btn.disabled = false;
            }
          });
          actionTd.appendChild(btn);
        } else {
          actionTd.textContent = "—";
        }
        tr.appendChild(actionTd);
        tbody.appendChild(tr);
      });
    }

    totalSalesEl.textContent = String(orders.length);
    approvedCountEl.textContent = String(approved);
    settledEl.textContent = approved > 0 ? "En proceso (T+1)" : "Al día";
  }

  render();
})();
