/* Ghost Fox :: Матрица — логика пульта, радара пинга и Panic Mode (v2) */
"use strict";

(function () {
  var API = (function () {
    var m = /[?&]api_port=(\d+)/.exec(location.search);
    return "http://127.0.0.1:" + (m ? m[1] : "18080");
  })();

  var ENGINES = {
    ddg: "https://duckduckgo.com/?q=",
    startpage: "https://www.startpage.com/sp/search?query=",
    brave: "https://search.brave.com/search?q=",
    searxng: "https://searx.be/search?q="
  };
  var UTM_KEYS = [
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "gclid", "fbclid", "yclid", "msclkid", "dclid", "igshid", "mc_cid", "mc_eid"
  ];

  function $(id) { return document.getElementById(id); }

  function log(msg, isErr) {
    var el = $("log");
    if (!el) return;
    el.textContent = msg;
    el.style.color = isErr ? "#ff3355" : "";
  }

  function stripUtm(url) {
    try {
      var u = new URL(url);
      var params = new URLSearchParams(u.search);
      var changed = false;
      UTM_KEYS.forEach(function (k) {
        if (params.has(k)) { params.delete(k); changed = true; }
      });
      u.search = params.toString();
      return changed ? u.toString() : url;
    } catch (e) {
      return url;
    }
  }

  function doSearch() {
    var q = $("q").value.trim();
    if (!q) return;
    var base = ENGINES[$("engine").value] || ENGINES.ddg;
    var target = base + encodeURIComponent(q);
    location.href = stripUtm(target);
  }

  function api(path, opts) {
    return fetch(API + path, opts).then(function (r) {
      return r.json().catch(function () { return {}; });
    });
  }

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c];
    });
  }

  function renderStatus(st) {
    var box = $("status");
    if (!st || st.ok !== true) {
      box.innerHTML = '<span class="v err">API: нет связи с kenny.exe</span>';
      return;
    }
    var pingTxt = (typeof st.ping_ms === "number" && st.ping_ms >= 0)
      ? st.ping_ms + " ms" : "нет связи";
    var eng = st.engine === "none" ? "не найден (положи xray.exe в dpi\\)" : st.engine;
    var wifi = st.wifi_host + ":" + st.wifi_port;
    var rows = [
      ["РЕЖИМ", st.mode, st.mode === "OFF"],
      ["SOCKS5 (браузер)", "127.0.0.1:" + st.socks_port, false],
      ["BACKEND", st.backend_port > 0 ? "127.0.0.1:" + st.backend_port : "прямой канал", st.mode === "OFF"],
      ["ТУННЕЛЬ", st.tunnel ? "АКТИВЕН" : "ОСТАНОВЛЕН", !st.tunnel],
      ["ДВИЖОК", eng, st.engine === "none"],
      ["КЛЮЧ VLESS", st.has_key ? "ИМПОРТИРОВАН" : "ОТСУТСТВУЕТ", !st.has_key],
      ["WIFI МОСТ", wifi, false],
      ["ПИНГ", pingTxt, typeof st.ping_ms !== "number" || st.ping_ms < 0],
      ["API", "127.0.0.1:" + st.api_port, false]
    ];
    box.innerHTML = rows.map(function (r) {
      return '<span class="k">' + esc(r[0]) + '</span> : <span class="v' + (r[2] ? " err" : "") + '">' +
             esc(r[1]) + "</span>";
    }).join("\n");

    var dot = $("dot");
    var ping = $("ping");
    var label = $("radar-label");
    var alive = st.tunnel === true || st.mode === "OFF" || st.mode === "DPI";
    dot.className = "dot " + (alive ? "up" : "down");
    ping.textContent = "ping: " + pingTxt;
    label.textContent = "SIGNAL: " + st.mode + (alive ? " // LINK UP" : " // LINK DOWN");

    var btns = document.querySelectorAll(".mode-btn[data-mode]");
    for (var i = 0; i < btns.length; i++)
      btns[i].classList.toggle("active", btns[i].dataset.mode === st.mode);
  }

  function refresh() {
    api("/status").then(renderStatus).catch(function () {
      var box = $("status");
      if (box) box.innerHTML = '<span class="v err">API: нет связи с kenny.exe</span>';
      $("dot").className = "dot down";
    });
  }

  function setMode(mode) {
    log("переключение на " + mode + "...");
    api("/mode?set=" + mode, { method: "POST" })
      .then(function (st) {
        renderStatus(st);
        if (st && st.ok === true) log("режим " + st.mode + " активен");
        else log("ошибка: " + (st && st.error ? st.error : "неизвестно"), true);
      })
      .catch(function () { log("API недоступен", true); });
  }

  function importKey() {
    var text = $("vless").value.trim();
    if (!text) {
      log("вставь vless:// ссылку в поле (или нажми PASTE)", true);
      return;
    }
    var m = /vless:\/\/\S+/.exec(text);
    if (!m) {
      log("vless:// не найден во вставленном тексте", true);
      return;
    }
    log("импорт ключа...");
    api("/import", { method: "POST", body: m[0] })
      .then(function (st) {
        if (st && st.ok === true) {
          log("ключ импортирован, конфиги dpi\\mob1.json и dpi\\mob2.json готовы");
          refresh();
        } else {
          log("ошибка импорта: " + (st && st.error ? st.error : "неизвестно"), true);
        }
      })
      .catch(function () { log("API недоступен", true); });
  }

  function wipeKey() {
    log("зачистка ключа...");
    api("/config", { method: "DELETE" })
      .then(function () {
        log("ключ и конфиги dpi\\ удалены");
        refresh();
      })
      .catch(function () { log("API недоступен", true); });
  }

  function pasteKey() {
    if (navigator.clipboard && navigator.clipboard.readText) {
      navigator.clipboard.readText().then(function (text) {
        if (text && /vless:\/\//i.test(text)) {
          $("vless").value = text.trim();
          log("вставлено из буфера обмена — жми IMPORT");
        } else {
          log("в буфере нет vless:// ссылки", true);
        }
      }).catch(function () {
        $("vless").focus();
        log("браузер запретил доступ к буферу — вставь вручную (Ctrl+V)", true);
      });
    } else {
      $("vless").focus();
      log("вставь вручную (Ctrl+V)", true);
    }
  }

  /* ---------------- Panic Mode: тройной клик по логотипу ---------------- */
  function panic() {
    try { localStorage.clear(); } catch (e) {}
    try { sessionStorage.clear(); } catch (e) {}
    fetch(API + "/config", { method: "DELETE" }).catch(function () {});
    document.title = "404 Not Found";
    document.documentElement.innerHTML =
      '<head><title>404 Not Found</title></head>' +
      '<body><center><h1>404 Not Found</h1><hr><em>nginx</em></center>' +
      '</body>';
    document.documentElement.style.background = "#ffffff";
  }

  function initPanic() {
    var clicks = 0, timer = null;
    $("logo").addEventListener("click", function () {
      clicks++;
      if (timer) clearTimeout(timer);
      timer = setTimeout(function () { clicks = 0; }, 900);
      if (clicks >= 3) {
        clicks = 0;
        panic();
      }
    });
  }

  /* ---------------- Матричный дождь ---------------- */
  function initRain() {
    var canvas = $("rain");
    var ctx = canvas.getContext("2d");
    var drops = [], fontSize = 14;
    var glyphs = "アイウエオカキクケコサシスセソタチツテトナニヌネノ0123456789ABCDEF<>/\\{}[]$#@%&*";

    function resize() {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
    }
    resize();
    window.addEventListener("resize", resize);

    function step() {
      var cols = Math.floor(canvas.width / fontSize);
      while (drops.length < cols)
        drops.push(Math.floor(Math.random() * -80));
      if (drops.length > cols) drops.length = cols;

      ctx.fillStyle = "rgba(5,7,10,0.09)";
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.font = fontSize + "px monospace";
      for (var i = 0; i < drops.length; i++) {
        var ch = glyphs.charAt(Math.floor(Math.random() * glyphs.length));
        var x = i * fontSize;
        var y = drops[i] * fontSize;
        ctx.fillStyle = Math.random() < 0.03 ? "#b8ffd9" : "#00ff88";
        ctx.fillText(ch, x, y);
        if (y > canvas.height && Math.random() > 0.975) drops[i] = 0;
        drops[i]++;
      }
      requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
  }

  function init() {
    initRain();
    initPanic();

    $("go").addEventListener("click", doSearch);
    $("q").addEventListener("keydown", function (e) {
      if (e.key === "Enter") doSearch();
    });

    var btns = document.querySelectorAll(".mode-btn[data-mode]");
    for (var i = 0; i < btns.length; i++)
      btns[i].addEventListener("click", function () { setMode(this.dataset.mode); });

    $("btn-import").addEventListener("click", importKey);
    $("btn-paste").addEventListener("click", pasteKey);
    $("btn-wipe").addEventListener("click", wipeKey);

    refresh();
    setInterval(refresh, 2500);
  }

  if (document.readyState === "loading")
    document.addEventListener("DOMContentLoaded", init);
  else
    init();
})();
