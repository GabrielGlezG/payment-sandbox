(function () {
  "use strict";

  var form = document.getElementById("card-form");
  var panInput = document.getElementById("pan");
  var expInput = document.getElementById("expiry");
  var cvvInput = document.getElementById("cvv");
  var brandEl = document.getElementById("card-brand");
  var statusEl = document.getElementById("status");
  if (!form || !panInput || !expInput || !cvvInput) {
    return;
  }

  function digitsOnly(val) {
    return (val || "").replace(/\D/g, "");
  }

  function detectBrand(digits) {
    if (/^4/.test(digits)) { return "VISA"; }
    if (/^(5[1-5]|2[2-7])/.test(digits)) { return "MASTERCARD"; }
    if (/^3[47]/.test(digits)) { return "AMEX"; }
    return "TARJETA";
  }

  function luhnValid(digits) {
    if (digits.length < 13 || digits.length > 19) { return false; }
    var sum = 0;
    var alt = false;
    for (var i = digits.length - 1; i >= 0; i--) {
      var n = parseInt(digits.charAt(i), 10);
      if (alt) {
        n *= 2;
        if (n > 9) { n -= 9; }
      }
      sum += n;
      alt = !alt;
    }
    return sum % 10 === 0;
  }

  function formatPan(digits) {
    var groups = digits.match(/.{1,4}/g);
    return groups ? groups.join(" ") : digits;
  }

  panInput.addEventListener("input", function () {
    var digits = digitsOnly(panInput.value).slice(0, 19);
    panInput.value = formatPan(digits);
    brandEl.textContent = detectBrand(digits);
    if (digits.length >= 13) {
      var ok = luhnValid(digits);
      panInput.classList.toggle("valid", ok);
      panInput.classList.toggle("invalid", !ok);
      if (!ok) {
        statusEl.className = "err";
        statusEl.textContent = "Revisa el número de tarjeta.";
      } else {
        statusEl.className = "ok";
        statusEl.textContent = "Número de tarjeta válido.";
      }
    } else {
      panInput.classList.remove("valid", "invalid");
      statusEl.className = "";
      statusEl.textContent = "";
    }
  });

  expInput.addEventListener("input", function () {
    var d = digitsOnly(expInput.value).slice(0, 4);
    expInput.value = d.length > 2 ? d.slice(0, 2) + "/" + d.slice(2) : d;
  });

  form.addEventListener("submit", async function (evt) {
    evt.preventDefault();
    var pan = digitsOnly(panInput.value);
    if (!luhnValid(pan)) {
      statusEl.className = "err";
      statusEl.textContent = "El número de tarjeta ingresado no es válido.";
      panInput.focus();
      return;
    }

    var expDigits = digitsOnly(expInput.value);
    if (expDigits.length !== 4) {
      statusEl.className = "err";
      statusEl.textContent = "Ingresa la fecha en formato MM/AA.";
      expInput.focus();
      return;
    }
    var expMonth = expDigits.slice(0, 2);
    var expYear = "20" + expDigits.slice(2, 4);
    var cvv = digitsOnly(cvvInput.value);
    var saveCardEl = document.getElementById("save_card");
    var saveCard = Boolean(saveCardEl && saveCardEl.checked);
    var params = new URLSearchParams(window.location.search);
    var customerId = (params.get("customer_id") || "").trim() || null;
    var brand = detectBrand(pan);

    statusEl.className = "";
    statusEl.textContent = "Validando tarjeta de forma segura...";

    try {
      var resp = await fetch("/tokenize", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          pan: pan,
          exp_month: expMonth,
          exp_year: expYear,
          cvv: cvv,
          save_card: saveCard && Boolean(customerId),
          token_type: saveCard && customerId ? "multi_use" : "single_use",
          customer_id: customerId,
          brand: brand
        })
      });

      if (!resp.ok) {
        statusEl.className = "err";
        statusEl.textContent = "No pudimos validar tu tarjeta. Revisa los datos.";
        return;
      }

      var data = await resp.json();
      var masked = "•••• •••• •••• " + data.last4;
      panInput.value = "";
      cvvInput.value = "";
      panInput.classList.remove("valid", "invalid");
      statusEl.className = "ok";
      statusEl.textContent = "Tarjeta lista: " + (data.brand || brand) + " " + masked;

      var targetOrigin = document.body.dataset.parentOrigin || "*";
      if (window.parent && window.parent !== window) {
        window.parent.postMessage(
          {
            type: "VAULT_TOKEN_CREATED",
            token: data.token,
            token_type: data.token_type || "single_use",
            customer_id: data.customer_id || customerId,
            last4: data.last4,
            brand: data.brand || brand,
            exp_month: data.exp_month,
            exp_year: data.exp_year,
            save_card: saveCard
          },
          targetOrigin
        );
      }
    } catch (_e) {
      statusEl.className = "err";
      statusEl.textContent = "No se pudo conectar con la pasarela segura.";
    }
  });
})();
