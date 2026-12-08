(function () {
  "use strict";
  var T = {
    en: {
      title: "Is this link safe?",
      sub: "Paste a suspicious link. We analyze the link itself — we never open the site.",
      ph: "https://example.com/login", scan: "Scan", scanning: "Scanning…",
      analyzed: "Analyzed:", score: "Risk score", why: "Why?",
      disc: "No tool is 100% accurate. “Low Risk” means no strong signs were found, not that the link is guaranteed safe. We don’t store the links you scan.",
      low: "Low Risk", suspicious: "Suspicious", high: "High Risk",
      none: "No suspicious signs were found in the link.",
      no_scheme: "No http/https was typed, so we assumed https:// for the analysis.",
      neterr: "Could not reach the server. Please try again.", pts: "pts", other: "Switch language", otherLabel: "العربية"
    },
    ar: {
      title: "هل الرابط ده آمن؟",
      sub: "الزق الرابط المشبوه. بنحلل شكل الرابط نفسه ومش بنفتح الموقع أبداً.",
      ph: "https://example.com/login", scan: "فحص", scanning: "جاري الفحص…",
      analyzed: "الرابط:", score: "درجة الخطورة", why: "ليه؟",
      disc: "مفيش أداة دقتها 100%. «خطورة منخفضة» معناها إننا ملقيناش علامات قوية، مش إن الرابط مضمون. ومش بنخزّن الروابط اللي بتفحصها.",
      low: "خطورة منخفضة", suspicious: "مشبوه", high: "خطورة عالية",
      none: "ملقيناش علامات مشبوهة في الرابط.",
      no_scheme: "مكتبتش http/https فافترضنا https:// في التحليل.",
      neterr: "مقدرناش نوصل للسيرفر. حاول تاني.", pts: "نقطة", other: "تغيير اللغة", otherLabel: "English"
    }
  };
  var lang = (navigator.language || "").indexOf("ar") === 0 ? "ar" : "en";
  try { var saved = localStorage.getItem("pg_lang"); if (saved === "ar" || saved === "en") lang = saved; } catch (e) {}

  var $ = function (id) { return document.getElementById(id); };
  var last = null, lastErr = null;

  function applyLang() {
    var t = T[lang];
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
    document.querySelectorAll("[data-i18n]").forEach(function (el) { el.textContent = t[el.dataset.i18n]; });
    document.querySelectorAll("[data-i18n-ph]").forEach(function (el) { el.placeholder = t[el.dataset.i18nPh]; });
    $("lang").textContent = t.otherLabel;
    if (last) render(last);
    if (lastErr) showError(lastErr);
  }

  function showError(e) {
    lastErr = e;
    var el = $("error");
    el.textContent = e.local ? T[lang][e.local] : (lang === "ar" ? e.message_ar : e.message_en);
    el.hidden = false;
  }

  function render(r) {
    var t = T[lang];
    var sec = $("result");
    sec.className = "card result " + r.level;
    $("badge").textContent = t[r.level];
    $("host").textContent = r.host;
    $("score").textContent = r.score;
    var ul = $("findings");
    ul.textContent = "";
    if (!r.findings.length) {
      var li = document.createElement("li"); li.textContent = t.none; ul.appendChild(li);
    }
    r.findings.forEach(function (f) {
      var li = document.createElement("li");
      li.textContent = (lang === "ar" ? f.ar : f.en) + " ";
      var s = document.createElement("small");
      s.textContent = "(+" + f.points + " " + t.pts + ")";
      li.appendChild(s);
      ul.appendChild(li);
    });
    var note = $("note");
    if (r.notes && r.notes.indexOf("no_scheme") >= 0) { note.textContent = t.no_scheme; note.hidden = false; }
    else { note.hidden = true; }
    sec.hidden = false;
  }

  $("lang").addEventListener("click", function () {
    lang = lang === "en" ? "ar" : "en";
    try { localStorage.setItem("pg_lang", lang); } catch (e) {}
    applyLang();
  });

  $("form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var btn = $("scan");
    $("error").hidden = true; lastErr = null;
    btn.disabled = true; btn.textContent = T[lang].scanning;
    fetch("/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: $("url").value })
    }).then(function (res) {
      return res.json().then(function (j) { return { ok: res.ok, j: j }; });
    }).then(function (o) {
      if (o.ok) { last = o.j; render(o.j); }
      else { last = null; $("result").hidden = true; showError(o.j); }
    }).catch(function () {
      last = null; $("result").hidden = true; showError({ local: "neterr" });
    }).then(function () {
      btn.disabled = false; btn.textContent = T[lang].scan;
    });
  });

  applyLang();
})();
