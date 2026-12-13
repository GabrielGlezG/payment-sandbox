(function () {
  "use strict";
  var vaultOrigin = document.body.dataset.vaultOrigin || "";
  var payBtn = document.getElementById("pay-btn");
  var resultEl = document.getElementById("result");
  var tokenState = null;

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
    payBtn.disabled = false;
    resultEl.textContent = "Token recibido (PAN jamás visto por merchant-ui):\n" + JSON.stringify(tokenState, null, 2);
  });

  payBtn.addEventListener("click", async function () {
    if (!tokenState) {
      return;
    }
    payBtn.disabled = true;
    resultEl.textContent = "Enviando pago token-only a merchant-app...";
    try {
      var resp = await fetch("/api/checkout", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          token: tokenState.token,
          last4: tokenState.last4,
          exp_month: tokenState.exp_month,
          exp_year: tokenState.exp_year,
          amount: parseFloat(document.getElementById("amount").value || "10.00"),
          currency: "USD",
          town_name: document.getElementById("town").value || "Santiago",
          country: (document.getElementById("country").value || "CL").toUpperCase()
        })
      });
      var data = await resp.json();
      resultEl.textContent = JSON.stringify(data, null, 2);
    } catch (_err) {
      resultEl.textContent = "Error al contactar merchant-app vía WAF.";
    } finally {
      payBtn.disabled = false;
    }
  });
})();
