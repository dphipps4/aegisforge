/* The instant demo: five short scenes that play by themselves, one after another, so a visitor
   sees how the product works without pressing anything. A tab jumps to its scene. */
(function () {
  "use strict";
  var STEP = 650;                                    // milliseconds between a scene's steps
  var HOLD = 2600;                                   // how long a finished scene stays before the next
  var order = ["detect", "tune", "contain", "recover", "setup"];
  var tabs = [].slice.call(document.querySelectorAll(".tabs button"));
  var stages = [].slice.call(document.querySelectorAll(".stage"));
  var navs = [].slice.call(document.querySelectorAll(".wnav i"));
  var timers = [], current = "detect", playing = true, started = false;
  var win = document.getElementById("window");
  var still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function later(fn, ms) { timers.push(setTimeout(fn, ms)); }
  function clear() { timers.forEach(clearTimeout); timers = []; }

  function countUp(node, to, ms, format) {
    var start = performance.now();
    (function frame() {
      var t = Math.max(0, Math.min(1, (performance.now() - start) / ms)), eased = 1 - Math.pow(1 - t, 3);
      node.textContent = format(to * eased);
      if (t < 1 && node.isConnected) requestAnimationFrame(frame);
    })();
  }
  var whole = function (v) { return Math.round(v).toLocaleString("en-US"); };
  var tenths = function (v) { return v.toFixed(1); };
  var clock = function (v) { var s = Math.round(v); return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0"); };

  function show(name, auto) {
    clear();
    current = name;
    var stage = stages.filter(function (s) { return s.dataset.scene === name; })[0];
    var steps = [].slice.call(stage.querySelectorAll("[data-step]"));
    var total = steps.length * STEP + HOLD;
    stages.forEach(function (s) { s.hidden = s !== stage; });
    // Every tab is unselected first and the layout is read once, so the selected tab's progress
    // bar (drawn on its ::after) starts again even when the same scene is shown twice in a row.
    tabs.forEach(function (t) { t.setAttribute("aria-selected", "false"); });
    void win.offsetWidth;
    tabs.forEach(function (t) {
      if (t.dataset.scene !== name) return;
      t.style.setProperty("--dur", (still ? 0 : total) + "ms");
      t.setAttribute("aria-selected", "true");
    });
    navs.forEach(function (n) { n.classList.toggle("on", n.dataset.n === name); });
    steps.forEach(function (s) { s.classList.remove("in"); });
    [].slice.call(stage.querySelectorAll("i[data-w]")).forEach(function (b) { b.style.width = "0"; });
    [].slice.call(stage.querySelectorAll(".pressed")).forEach(function (p) { p.classList.remove("pressed"); });

    steps.forEach(function (step, i) {
      later(function () {
        step.classList.add("in");
        var press = step.querySelector("[data-press]");
        if (press) later(function () { press.classList.add("pressed"); }, STEP * 0.6);
        var count = step.querySelector("[data-to]") || (step.matches("[data-to]") ? step : null);
        if (count) countUp(count, +count.dataset.to, 1400, whole);
        var c = step.querySelector("[data-clock]");
        if (c) countUp(c, 3.0, STEP * 5, tenths);
        var bar = step.querySelector("i[data-w]");
        if (bar) bar.style.width = bar.dataset.w + "%";
        var t = step.querySelector("[data-timer]");
        if (t) countUp(t, 252, 1500, clock);
      }, still ? 0 : (i + 1) * STEP);
    });
    if (auto && playing && !still) {
      later(function () { show(order[(order.indexOf(name) + 1) % order.length], true); }, total);
    }
  }

  tabs.forEach(function (t) {
    t.addEventListener("click", function () { playing = false; show(t.dataset.scene, false); });
  });
  var replay = document.getElementById("replay");
  if (replay) replay.addEventListener("click", function () { playing = true; show("detect", true); });

  // Start when the demo scrolls into view, and stop the cycle while the tab is in the background.
  if (win && "IntersectionObserver" in window) {
    new IntersectionObserver(function (entries) {
      if (entries[0].isIntersecting && !started) { started = true; show("detect", true); }
    }, { threshold: 0.25 }).observe(win);
  } else if (win) { started = true; show("detect", true); }
  // In the background the timers stop. On return the current scene plays again from its start:
  // cycling on if it was cycling, or once if a visitor had picked a tab.
  document.addEventListener("visibilitychange", function () {
    if (document.hidden) clear(); else if (started) show(current, playing);
  });

  /* The contact form posts to /contact on the same host. */
  var form = document.getElementById("contact-form"), status = document.getElementById("status");
  if (form) form.addEventListener("submit", function (event) {
    event.preventDefault();
    var data = { name: form.name.value.trim(), email: form.email.value.trim(), message: form.message.value.trim() };
    status.className = "";
    if (!data.email || !data.message) { status.className = "bad"; status.textContent = "Please give your email and a message."; return; }
    var button = form.querySelector("button");
    button.disabled = true; status.textContent = "Sending…";
    fetch("/contact", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data) })
      .then(function (r) {
        if (r.ok) { status.textContent = "Thank you. We will write back."; form.reset(); return; }
        status.className = "bad";
        if (r.status === 400) status.textContent = "Please check your email address and your message.";
        else if (r.status === 429) status.textContent = "Too many messages from here. Please try again in a few minutes.";
        else status.textContent = "That did not send. Please try again in a minute.";
      })
      .catch(function () { status.className = "bad"; status.textContent = "That did not send. Please check your connection and try again."; })
      .then(function () { button.disabled = false; });
  });
})();
