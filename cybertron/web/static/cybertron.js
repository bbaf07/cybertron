/* CyberTron : comportements de l'interface (thème, menus, recherche, autocomplétion, flux simulé) */
(function () {
  "use strict";
  var CT = window.CT || { urls: {} };
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  var esc = function (t) { return String(t).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); };
  var debounce = function (fn, ms) { var t; return function () { var a = arguments, c = this; clearTimeout(t); t = setTimeout(function () { fn.apply(c, a); }, ms); }; };
  var ICONS = {
    page: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/>',
    incident: '<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>',
    user: '<path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>'
  };

  /* ---- thème ---- */
  var root = document.documentElement, tbtn = $("#themeToggle");
  var SUN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>';
  var MOON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>';
  function paintTheme() { if (tbtn) tbtn.innerHTML = root.getAttribute("data-theme") === "dark" ? SUN : MOON; }
  if (tbtn) tbtn.addEventListener("click", function () {
    var n = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", n); try { localStorage.setItem("dash26-theme", n); } catch (e) {} paintTheme();
  });
  paintTheme();

  /* ---- menus déroulants ---- */
  $$("[data-dropdown]").forEach(function (b) {
    b.addEventListener("click", function (e) {
      e.stopPropagation(); var w = b.closest(".dd-wrap"), open = w.classList.contains("is-open");
      $$(".dd-wrap.is-open").forEach(function (x) { x.classList.remove("is-open"); }); if (!open) w.classList.add("is-open");
    });
    b.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); b.click(); } });
  });
  document.addEventListener("click", function (e) { if (!e.target.closest(".dd-wrap")) $$(".dd-wrap.is-open").forEach(function (x) { x.classList.remove("is-open"); }); });

  /* ---- tiroir mobile ---- */
  var back = document.createElement("div"); back.className = "drawer-backdrop"; document.body.appendChild(back);
  var setDrawer = function (o) { document.body.classList.toggle("has-drawer-open", o); };
  $$("[data-drawer-open]").forEach(function (b) { b.addEventListener("click", function () { setDrawer(true); }); });
  back.addEventListener("click", function () { setDrawer(false); });
  $$(".d-sidebar .nav-link").forEach(function (a) { a.addEventListener("click", function () { setDrawer(false); }); });

  /* ---- palette de recherche (Ctrl K) avec autocomplétion ---- */
  var pal = null, palItems = [], palSel = 0;
  function buildPalette() {
    pal = document.createElement("div"); pal.className = "palette-backdrop";
    pal.innerHTML = '<div class="palette-modal" role="dialog" aria-modal="true" aria-label="Recherche"><div class="palette-input-row">' +
      '<svg class="palette-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></svg>' +
      '<input class="palette-input" type="text" placeholder="Page, incident, IP, compte…" autocomplete="off" spellcheck="false" aria-label="Rechercher"><span class="palette-esc">esc</span></div>' +
      '<div class="palette-results" role="listbox"></div></div>';
    document.body.appendChild(pal);
    var input = $(".palette-input", pal);
    pal.addEventListener("mousedown", function (e) { if (e.target === pal) closePalette(); });
    input.addEventListener("input", debounce(function () { query(input.value); }, 110));
    input.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown") { e.preventDefault(); selectPal(palSel + 1); }
      else if (e.key === "ArrowUp") { e.preventDefault(); selectPal(palSel - 1); }
      else if (e.key === "Enter") { e.preventDefault(); if (palItems[palSel]) location.href = palItems[palSel].href; }
    });
  }
  function selectPal(n) {
    if (!palItems.length) return; palSel = (n + palItems.length) % palItems.length;
    $$(".palette-item", pal).forEach(function (el, i) { el.setAttribute("aria-selected", i === palSel ? "true" : "false"); if (i === palSel) el.scrollIntoView({ block: "nearest" }); });
  }
  function query(q) {
    fetch(CT.urls.search + "?q=" + encodeURIComponent(q), { credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (d) {
      palItems = d.results || []; palSel = 0; var box = $(".palette-results", pal);
      box.innerHTML = palItems.length ? palItems.map(function (it, i) {
        return '<a class="palette-item" role="option" aria-selected="' + (i === 0) + '" href="' + esc(it.href) + '"><svg viewBox="0 0 24 24">' + (ICONS[it.kind] || ICONS.page) + '</svg><span>' + esc(it.label) + '</span><small>' + esc(it.hint || it.section) + '</small></a>';
      }).join("") : '<div class="palette-item muted">Aucun résultat pour « ' + esc(q) + ' ».</div>';
    }).catch(function () {});
  }
  function openPalette() { if (!pal) buildPalette(); document.body.classList.add("has-palette-open"); var i = $(".palette-input", pal); i.value = ""; query(""); setTimeout(function () { i.focus(); }, 30); }
  function closePalette() { document.body.classList.remove("has-palette-open"); }
  $$("[data-palette-open]").forEach(function (b) { b.addEventListener("click", openPalette); });
  document.addEventListener("keydown", function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" && $("[data-palette-open]")) { e.preventDefault(); openPalette(); }
    else if (e.key === "Escape") { closePalette(); setDrawer(false); closeSuggest(); }
  });

  /* ---- autocomplétion des champs de saisie (data-suggest="incident|entity|user") ---- */
  var sugBox = null, sugInput = null, sugSel = -1;
  function closeSuggest() { if (sugBox) { sugBox.remove(); sugBox = null; } sugInput = null; }
  function applySuggest(input, value) {
    input.value = value; closeSuggest(); input.dispatchEvent(new Event("input", { bubbles: true }));
  }
  function showSuggest(input, items) {
    closeSuggest(); if (!items.length) return;
    sugInput = input; sugSel = -1; sugBox = document.createElement("div"); sugBox.className = "suggest-list"; sugBox.setAttribute("role", "listbox");
    sugBox.innerHTML = items.map(function (it) { return '<button type="button" role="option" data-v="' + esc(it.value) + '"><span>' + esc(it.value) + '</span><small>' + esc(it.label) + '</small></button>'; }).join("");
    input.closest(".suggest-wrap").appendChild(sugBox);
    $$("button", sugBox).forEach(function (b) { b.addEventListener("mousedown", function (e) { e.preventDefault(); applySuggest(input, b.getAttribute("data-v")); }); });
  }
  var fetchSuggest = debounce(function (input) {
    fetch(CT.urls.suggest + "?kind=" + input.getAttribute("data-suggest") + "&q=" + encodeURIComponent(input.value), { credentials: "same-origin" })
      .then(function (r) { return r.json(); }).then(function (d) { if (document.activeElement === input) showSuggest(input, d.items || []); }).catch(function () {});
  }, 120);
  document.addEventListener("input", function (e) { if (e.target.matches && e.target.matches("[data-suggest]")) fetchSuggest(e.target); });
  document.addEventListener("focusin", function (e) { if (e.target.matches && e.target.matches("[data-suggest]")) fetchSuggest(e.target); });
  document.addEventListener("focusout", function (e) { if (e.target.matches && e.target.matches("[data-suggest]")) setTimeout(closeSuggest, 120); });
  document.addEventListener("keydown", function (e) {
    var input = e.target; if (!input.matches || !input.matches("[data-suggest]") || !sugBox || sugInput !== input) return;
    var bs = $$("button", sugBox);
    if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); sugSel = (sugSel + (e.key === "ArrowDown" ? 1 : -1) + bs.length) % bs.length; bs.forEach(function (b, i) { b.setAttribute("aria-selected", i === sugSel); }); }
    else if (e.key === "Enter" && sugSel >= 0) { e.preventDefault(); applySuggest(input, bs[sugSel].getAttribute("data-v")); }
    else if (e.key === "Tab" && bs.length === 1) { applySuggest(input, bs[0].getAttribute("data-v")); }
  });

  /* ---- filtre instantané des tableaux et listes ---- */
  function liveFilter(inputSel, itemSel, counter) {
    var input = $(inputSel); if (!input) return;
    var run = function () {
      var q = input.value.trim().toLowerCase(), n = 0;
      $$(itemSel).forEach(function (el) {
        var hay = (el.getAttribute("data-filter") || el.textContent).toLowerCase(), ok = !q || hay.indexOf(q) !== -1;
        var host = el.closest("li") || el; host.hidden = !ok; if (ok) n++;
      });
      if (counter && $(counter)) $(counter).textContent = n;
    };
    input.addEventListener("input", run); run();
  }
  function initFilters() {
    liveFilter("#tableFilter", "#incTable tbody tr.row-link", "#rowCount");
    liveFilter("#queueFilter", "#queue .q-item");
    liveFilter("#userFilter", "#userTable tbody tr");
  }
  initFilters();
  document.addEventListener("click", function (e) {
    var tr = e.target.closest && e.target.closest("tr.row-link");
    if (tr && !e.target.closest("a,button,input,select")) location.href = tr.getAttribute("data-href");
  });

  /* ---- formulaires : mot de passe, confirmation, attente ---- */
  $$("[data-toggle-password]").forEach(function (b) {
    b.addEventListener("click", function () { var i = document.getElementById(b.getAttribute("data-toggle-password")); i.type = i.type === "password" ? "text" : "password"; b.setAttribute("aria-pressed", i.type === "text"); });
  });
  var pw = $("[data-strength]"), bar = $("#pwBar");
  if (pw && bar) pw.addEventListener("input", function () {
    var v = pw.value, s = Math.min(4, (v.length >= 8) + (v.length >= 12) + (/[A-Z]/.test(v) && /[a-z]/.test(v)) + (/\d/.test(v) || /[^\w]/.test(v)));
    bar.style.width = (v ? 20 + s * 20 : 0) + "%"; bar.style.background = ["var(--danger)", "var(--danger)", "var(--warning)", "var(--success)", "var(--success)"][s];
  });
  $$("form[data-confirm]").forEach(function (f) { f.addEventListener("submit", function (e) { if (!confirm(f.getAttribute("data-confirm"))) e.preventDefault(); }); });
  $$("[data-busy]").forEach(function (b) { var f = b.form; if (f) f.addEventListener("submit", function () { b.disabled = true; b.textContent = b.getAttribute("data-busy"); }); });

  /* ---- fluidité : barre de chargement, messages, compteurs ---- */
  var navBar = document.createElement("div"); navBar.className = "nav-progress"; document.body.appendChild(navBar);
  var barTimer = null;
  function barStart() { clearTimeout(barTimer); navBar.style.transition = "none"; navBar.style.width = "0"; navBar.style.opacity = "1";
    requestAnimationFrame(function () { navBar.style.transition = "width 8s cubic-bezier(.1,.8,.2,1)"; navBar.style.width = "85%"; }); }
  function barDone() { navBar.style.transition = "width .2s ease"; navBar.style.width = "100%"; barTimer = setTimeout(function () { navBar.style.opacity = "0"; }, 220); }
  function notify(msg, kind) {
    var box = $(".flashes") || (function () { var d = document.createElement("div"); d.className = "flashes"; $("#content").insertBefore(d, $("#content").firstChild); return d; })();
    var a = document.createElement("div"); a.className = "alert " + (kind || "info") + " toast-in"; a.innerHTML = "<span class=\"ico\"></span><div>" + esc(msg) + "</div>"; box.appendChild(a); autoDismiss(a);
  }
  function autoDismiss(el) { setTimeout(function () { el.classList.add("toast-out"); setTimeout(function () { el.remove(); }, 400); }, 7000); }
  $$(".flashes .alert").forEach(autoDismiss);
  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  function countUp() {
    if (reduce) return;
    $$(".kpi-value").forEach(function (el) {
      var txt = el.textContent.trim(); if (!/^\d{1,6}$/.test(txt)) return; var n = parseInt(txt, 10); if (n < 2) return; var t0 = null;
      (function tick(t) { t0 = t0 || t; var k = Math.min(1, (t - t0) / 650); el.textContent = Math.round(n * (1 - Math.pow(1 - k, 3))); if (k < 1) requestAnimationFrame(tick); else el.textContent = n; })(performance.now());
    });
  }
  countUp();

  /* ---- Enquête : un clic sur un incident change le dossier à droite, sans recharger la page ---- */
  function markCurrent(id) { $$("#queue .q-item").forEach(function (a) { a.classList.toggle("is-current", a.getAttribute("data-inc") === id); }); }
  function swapFrom(html, withQueue) {
    var doc = new DOMParser().parseFromString(html, "text/html"), fresh = doc.getElementById("dossier"), cur = $("#dossier");
    if (!fresh || !cur) return false;
    var hero = $(".hero"), fh = doc.querySelector(".hero"); if (hero && fh) hero.innerHTML = fh.innerHTML;
    cur.innerHTML = fresh.innerHTML; cur.setAttribute("data-inc", fresh.getAttribute("data-inc") || "");
    if (withQueue) {
      var q = $("#queue"), fq = doc.getElementById("queue"); if (q && fq) { q.innerHTML = fq.innerHTML; var f = $("#queueFilter"); if (f) f.dispatchEvent(new Event("input")); }
      var cnt = $("#file .badge"), fc = doc.querySelector("#file .badge"); if (cnt && fc) cnt.textContent = fc.textContent;
    }
    markCurrent(fresh.getAttribute("data-inc") || "");
    var old = $(".flashes"), fl = doc.querySelector(".flashes"); if (old) old.remove();
    if (fl) { $("#content").insertBefore(fl, $("#content").firstChild); $$(".flashes .alert").forEach(autoDismiss); }
    cur.classList.remove("swap-in"); void cur.offsetWidth; cur.classList.add("swap-in");
    return true;
  }
  function loadDossier(url, push) {
    var d = $("#dossier"); if (!d) { location.href = url; return; }
    d.classList.add("is-loading"); barStart();
    fetch(url, { credentials: "same-origin", headers: { "X-Requested-With": "fetch" } }).then(function (r) { return r.text(); }).then(function (html) {
      if (!swapFrom(html, false)) { location.href = url; return; }
      if (push) history.pushState({ swap: 1 }, "", url);
      if (window.innerWidth < 1100) d.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" });
    }).catch(function () { location.href = url; }).then(function () { d.classList.remove("is-loading"); barDone(); });
  }
  document.addEventListener("click", function (e) {
    var a = e.target.closest && e.target.closest("a[data-swap-link]");
    if (!a || e.button || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || !$("#dossier")) return;
    e.preventDefault(); if (a.getAttribute("data-inc") === ($("#dossier").getAttribute("data-inc") || "")) return; loadDossier(a.href, true);
  });
  window.addEventListener("popstate", function () { if ($("#dossier") && $(".q-item")) loadDossier(location.href, false); });
  document.addEventListener("submit", function (e) {
    var f = e.target; if (!f.matches || !f.matches("form[data-swap]")) return; e.preventDefault();
    var btn = f.querySelector("button[type=submit]"); if (btn) btn.disabled = true; barStart();
    fetch(f.action, { method: "POST", body: new FormData(f), credentials: "same-origin", headers: { "X-Requested-With": "fetch" } }).then(function (r) {
      var json = (r.headers.get("content-type") || "").indexOf("json") !== -1;
      return r.text().then(function (t) { if (json) { try { notify(JSON.parse(t).error, "danger"); } catch (x) {} if (btn) btn.disabled = false; return; }
        if (!swapFrom(t, true)) f.submit(); });
    }).catch(function () { f.submit(); }).then(barDone);
  });

  /* ---- actualisation douce de la page (sans perdre la position) ---- */
  function refreshQueue() {
    return fetch(location.href, { credentials: "same-origin", headers: { "X-Requested-With": "fetch" } }).then(function (r) { return r.text(); }).then(function (html) {
      var doc = new DOMParser().parseFromString(html, "text/html"), q = $("#queue"), fq = doc.getElementById("queue"); if (!q || !fq) return;
      var keep = ($("#dossier") || {}).getAttribute ? $("#dossier").getAttribute("data-inc") : "";
      q.innerHTML = fq.innerHTML; markCurrent(keep); var f = $("#queueFilter"); if (f) f.dispatchEvent(new Event("input"));
      var cnt = $("#file .badge"), fc = doc.querySelector("#file .badge"); if (cnt && fc) cnt.textContent = fc.textContent;
    }).catch(function () {});
  }
  function refreshMain() {
    if ($("#queue") && $("#dossier")) return refreshQueue();         // Enquête : on ne touche pas au dossier ouvert
    var y = window.scrollY, active = document.activeElement && document.activeElement.id;
    return fetch(location.href, { credentials: "same-origin", headers: { "X-Requested-With": "fetch" } }).then(function (r) { return r.text(); }).then(function (html) {
      var doc = new DOMParser().parseFromString(html, "text/html"), fresh = doc.getElementById("content"), cur = document.getElementById("content");
      if (!fresh || !cur) return;
      var live = $("#liveToggle") && $("#liveToggle").checked, speed = $("#liveSpeed") && $("#liveSpeed").value, batch = $("#batchSize") && $("#batchSize").value;
      var filter = $("#tableFilter") && $("#tableFilter").value;
      cur.innerHTML = fresh.innerHTML; bindLive(live, speed, batch);
      initFilters();
      if (filter && $("#tableFilter")) { $("#tableFilter").value = filter; $("#tableFilter").dispatchEvent(new Event("input")); }
      var nb = doc.getElementById("bellCount"), bc = $("#bellCount");
      if (nb && bc) { bc.textContent = nb.textContent; bc.hidden = nb.hidden; }
      window.scrollTo(0, y); if (active && document.getElementById(active)) document.getElementById(active).focus({ preventScroll: true });
    }).catch(function () {});
  }

  /* ---- flux simulé : lecture en direct, lot, tout ingérer ---- */
  var timer = null, SPEED = { "Lente": 60, "Normale": 160, "Rapide": 450 };
  function csrfHeaders() { return { "Content-Type": "application/json", "X-CSRF-Token": CT.csrf, "X-Requested-With": "fetch" }; }
  function step(body) {
    return fetch(CT.urls.stream, { method: "POST", credentials: "same-origin", headers: csrfHeaders(), body: JSON.stringify(body) }).then(function (r) {
      if (!r.ok) return r.json().then(function (j) { throw new Error(j.error || "Erreur"); }); return r.json();
    });
  }
  function paintStream(d) {
    var bar = $("#liveBar"), txt = $("#liveText");
    if (bar) bar.style.width = d.pct.toFixed(1) + "%";
    if (txt) txt.textContent = d.pos + " / " + d.total + " journaux" + (d.last_ts ? " · " + d.last_ts : "");
  }
  function stopLive() { clearInterval(timer); timer = null; var t = $("#liveToggle"); if (t) t.checked = false; var b = $("#liveBadge"); if (b) b.textContent = "En pause"; }
  function runStep(body) {
    return step(body).then(function (d) {
      paintStream(d);
      if (d.created.length) return refreshMain();
      if (d.done) { stopLive(); return refreshMain(); }
    }).catch(function (e) { stopLive(); var b = $("#liveBadge"); if (b) b.textContent = e.message; });
  }
  function bindLive(wasLive, speed, batch) {
    var t = $("#liveToggle"); if (!t) return;
    if (speed) $("#liveSpeed").value = speed; if (batch) $("#batchSize").value = batch;
    t.checked = !!wasLive && !!timer;
    t.addEventListener("change", function () {
      if (t.checked) {
        $("#liveBadge").textContent = "En direct";
        timer = setInterval(function () { runStep({ op: "step", n: SPEED[$("#liveSpeed").value] || 160 }); }, 1500);
      } else stopLive();
    });
    $("#batchBtn").addEventListener("click", function () { runStep({ op: "step", n: parseInt($("#batchSize").value, 10) }); });
    $("#allBtn").addEventListener("click", function () { if (confirm("Ingérer tout le reste de la journée ?")) runStep({ op: "all" }); });
  }
  if ($("#liveToggle")) bindLive(false);

  /* ---- veille : la page se met à jour quand un incident arrive d'ailleurs (connecteur, autre analyste) ---- */
  var known = null;
  setInterval(function () {
    if (document.hidden || timer || !CT.urls.state) return;
    fetch(CT.urls.state, { credentials: "same-origin" }).then(function (r) { return r.ok ? r.json() : null; }).then(function (s) {
      if (!s) return; var sig = s.incidents + ":" + s.pending;
      if (known !== null && sig !== known && $("[data-active=control], [data-active=investigation]") && !document.querySelector("form:focus-within textarea")) refreshMain();
      known = sig; var bc = $("#bellCount"); if (bc) { bc.textContent = s.pending; bc.hidden = !s.pending; }
    }).catch(function () {});
  }, 8000);
})();

/* ---- animations d'arrivée : compteurs qui défilent, puis on coupe les animations d'entrée
   pour que l'actualisation en direct ne refasse pas tout le spectacle ---- */
(function () {
  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  function countUp(el) {
    var txt = (el.textContent || "").trim(), m = txt.match(/^(\d+(?:[.,]\d+)?)(.*)$/);
    if (!m) return;
    var target = parseFloat(m[1].replace(",", ".")), dec = (m[1].split(/[.,]/)[1] || "").length, sep = m[1].indexOf(",") > -1 ? "," : ".";
    if (!target) return;
    var t0 = null, dur = 1100;
    function frame(t) {
      if (t0 === null) t0 = t;
      var k = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - k, 3);
      el.textContent = (target * e).toFixed(dec).replace(".", sep) + m[2];
      if (k < 1) requestAnimationFrame(frame); else el.textContent = txt;
    }
    requestAnimationFrame(frame);
  }
  if (!reduce) document.querySelectorAll(".kpi-value, [data-count]").forEach(countUp);
  setTimeout(function () { document.body.classList.remove("ct-intro"); }, reduce ? 0 : 2600);
})();

/* ---- effets modernes : thème en cercle, lumière qui suit la souris, apparition au défilement, ondulation ---- */
(function () {
  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var root = document.documentElement;

  // Changement de thème : le nouveau thème s'ouvre en cercle depuis le bouton (capture avant l'écouteur existant)
  var tbtn = document.getElementById("themeToggle");
  if (tbtn && document.startViewTransition && !reduce) {
    tbtn.addEventListener("click", function (e) {
      e.stopImmediatePropagation();
      var r = tbtn.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2;
      var end = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
      var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.classList.add("theme-switching");
      var t = document.startViewTransition(function () {
        root.setAttribute("data-theme", next);
        try { localStorage.setItem("dash26-theme", next); } catch (err) {}
        tbtn.innerHTML = next === "dark"
          ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>'
          : '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>';
      });
      t.ready.then(function () {
        root.animate({ clipPath: ["circle(0px at " + x + "px " + y + "px)", "circle(" + end + "px at " + x + "px " + y + "px)"] },
          { duration: 650, easing: "cubic-bezier(.4,0,.2,1)", pseudoElement: "::view-transition-new(root)" });
      }).catch(function () {});
      t.finished.then(function () { root.classList.remove("theme-switching"); }, function () { root.classList.remove("theme-switching"); });
    }, true);
  }

  // Lumière qui suit la souris (délégation : marche aussi après l'actualisation en direct)
  document.addEventListener("pointermove", function (e) {
    var c = e.target.closest && e.target.closest(".card, .kpi-card"); if (!c) return;
    var r = c.getBoundingClientRect();
    c.style.setProperty("--mx", (e.clientX - r.left) + "px"); c.style.setProperty("--my", (e.clientY - r.top) + "px");
  }, { passive: true });

  // Ondulation au clic
  document.addEventListener("pointerdown", function (e) {
    if (reduce) return; var b = e.target.closest && e.target.closest(".btn"); if (!b || b.disabled) return;
    var r = b.getBoundingClientRect(), s = Math.max(r.width, r.height) * 2.2, d = document.createElement("span");
    d.className = "ripple"; d.style.width = d.style.height = s + "px";
    d.style.left = (e.clientX - r.left - s / 2) + "px"; d.style.top = (e.clientY - r.top - s / 2) + "px";
    b.appendChild(d); setTimeout(function () { d.remove(); }, 650);
  });

  // Apparition au défilement des cartes situées sous l'écran au chargement
  if (!reduce && "IntersectionObserver" in window) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) { if (en.isIntersecting) { en.target.classList.add("is-in"); io.unobserve(en.target); } });
    }, { threshold: 0.12, rootMargin: "0px 0px -40px 0px" });
    document.querySelectorAll(".grid > .card").forEach(function (c) {
      if (c.getBoundingClientRect().top > innerHeight) { c.classList.add("reveal"); io.observe(c); }
    });
  }
})();
