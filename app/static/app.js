(function () {
  "use strict";

  // Attach CSRF header to HTMX requests automatically
  document.addEventListener("htmx:configRequest", function (evt) {
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (meta && meta.content) {
      evt.detail.headers["X-CSRF-Token"] = meta.content;
    }
  });

  // Progressive-enhancement Whitelist / Blocklist Chip Editor (zero inline scripts)
  function initChipEditors() {
    document.querySelectorAll("[data-chip-editor]").forEach(function (container) {
      var hiddenInput = container.querySelector("input[type='hidden']");
      var listEl = container.querySelector(".chip-list");
      var textInput = container.querySelector(".chip-text-input");
      var addBtn = container.querySelector(".chip-add-btn");
      var variant = container.getAttribute("data-chip-variant") || "allow";
      if (!hiddenInput || !listEl || !textInput || !addBtn) return;

      var items = (hiddenInput.value || "")
        .split(",")
        .map(function (s) { return s.trim(); })
        .filter(Boolean);

      function sync() {
        hiddenInput.value = items.join(", ");
        listEl.innerHTML = "";
        items.forEach(function (val, idx) {
          var span = document.createElement("span");
          span.className = "chip chip-" + variant;
          span.appendChild(document.createTextNode(val));

          var btn = document.createElement("button");
          btn.type = "button";
          btn.className = "chip-rm";
          btn.setAttribute("aria-label", "Remove " + val);
          btn.textContent = "\u00d7";
          btn.addEventListener("click", function () {
            items.splice(idx, 1);
            sync();
          });
          span.appendChild(btn);
          listEl.appendChild(span);
        });
      }

      function addFromInput() {
        var raw = (textInput.value || "").trim();
        if (!raw) return;
        raw.split(",").forEach(function (part) {
          var clean = part.trim();
          if (clean && items.indexOf(clean) === -1) {
            items.push(clean);
          }
        });
        textInput.value = "";
        sync();
      }

      addBtn.addEventListener("click", addFromInput);
      textInput.addEventListener("keydown", function (e) {
        if (e.key === "Enter") {
          e.preventDefault();
          addFromInput();
        }
      });
      sync();
    });
  }

  // Live SSE log streaming on run detail page
  function initLiveLog() {
    var logEl = document.getElementById("live-log");
    if (!logEl) return;
    var streamUrl = logEl.getAttribute("data-stream-url");
    var isActive = logEl.getAttribute("data-active") === "true";
    if (!streamUrl || !isActive) return;

    var source = new EventSource(streamUrl);
    source.addEventListener("log", function (e) {
      logEl.textContent += (logEl.textContent ? "\n" : "") + e.data;
      logEl.scrollTop = logEl.scrollHeight;
    });
    source.addEventListener("done", function () {
      source.close();
      window.location.reload();
    });
    source.onerror = function () {
      source.close();
    };
  }

  document.addEventListener("DOMContentLoaded", function () {
    initChipEditors();
    initLiveLog();
  });
})();
