(function () {
  "use strict";
  var form = document.getElementById("card-form");
  var statusEl = document.getElementById("status");
  if (!form) {
    return;
  }

  form.addEventListener("submit", async function (evt) {
    evt.preventDefault();
    statusEl.textContent = "Tokenizando de forma segura...";

    var pan = (document.getElementById("pan").value || "").replace(/\s|-/g, "");
    var expMonth = (document.getElementById("exp_month").value || "").trim();
    var expYear = (document.getElementById("exp_year").value || "").trim();
    var cvv = (document.getElementById("cvv").value || "").trim();

    try {
      var resp = await fetch("/tokenize", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          pan: pan,
          exp_month: expMonth,
          exp_year: expYear,
          cvv: cvv
        })
      });

      if (!resp.ok) {
        var err = await resp.json().catch(function () { return {}; });
        statusEl.textContent = err.detail || "Error al tokenizar tarjeta.";
        return;
      }

      var data = await resp.json();
      document.getElementById("pan").value = "";
      document.getElementById("cvv").value = "";
      statusEl.textContent = "Tarjeta tokenizada: **** " + data.last4;

      var targetOrigin = document.body.dataset.parentOrigin || "*";
      if (window.parent && window.parent !== window) {
        window.parent.postMessage(
          {
            type: "VAULT_TOKEN_CREATED",
            token: data.token,
            last4: data.last4,
            exp_month: data.exp_month,
            exp_year: data.exp_year
          },
          targetOrigin
        );
      }
    } catch (_e) {
      statusEl.textContent = "Error de conexión TLS con token-vault-hsm.";
    }
  });
})();
