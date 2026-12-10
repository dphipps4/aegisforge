/* The calm scene behind the page: a forest valley, a river, and flowers, drawn as SVG by this
   script. No image files and no video. The same seed always draws the same valley.
   Palette: the site's blues for sky, hills and water; soft greens for the forest; small
   flowers in white, pink and yellow. It never goes dark. */
(function () {
  "use strict";
  var NS = "http://www.w3.org/2000/svg";

  function rng(seed) {                       // small seeded generator, so the valley is stable
    var s = seed >>> 0;
    return function () {
      s = (s + 0x6D2B79F5) >>> 0;
      var t = Math.imul(s ^ (s >>> 15), 1 | s);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  function el(name, attrs, parent) {
    var node = document.createElementNS(NS, name);
    for (var k in attrs) node.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(node);
    return node;
  }

  // A soft ridge line across the width, as a closed path down to the bottom.
  function ridge(rand, W, H, base, height, bumps) {
    var pts = [], i;
    for (i = 0; i <= bumps; i++) pts.push([W * i / bumps, base - height * (0.35 + 0.65 * rand())]);
    var d = "M0," + H + " L0," + pts[0][1];
    for (i = 1; i < pts.length; i++) {
      var p = pts[i - 1], q = pts[i], mx = (p[0] + q[0]) / 2;
      d += " C" + mx + "," + p[1] + " " + mx + "," + q[1] + " " + q[0] + "," + q[1];
    }
    return d + " L" + W + "," + H + " Z";
  }

  // A conifer: three stacked soft triangles and a short trunk.
  function conifer(g, x, y, h, fill, sway, rand) {
    var t = el("g", { "class": sway ? "tree" : "" }, g), w = h * 0.42;
    if (sway) t.style.animationDelay = (-rand() * 11).toFixed(1) + "s";
    el("rect", { x: x - h * 0.03, y: y - h * 0.12, width: h * 0.06, height: h * 0.14, fill: "#8a9bb0", opacity: 0.5 }, t);
    for (var i = 0; i < 3; i++) {
      var top = y - h + i * h * 0.2, bot = y - h * 0.1 - (2 - i) * h * 0.2 + h * 0.2, half = w * (0.42 + i * 0.29);
      el("path", { d: "M" + x + "," + top + " Q" + (x + half * 0.5) + "," + (top + (bot - top) * 0.7) + " " + (x + half) + "," + bot +
        " Q" + x + "," + (bot + h * 0.035) + " " + (x - half) + "," + bot + " Q" + (x - half * 0.5) + "," + (top + (bot - top) * 0.7) + " " + x + "," + top + "Z",
        fill: fill }, t);
    }
  }
  // A round leafy tree, for variety among the conifers.
  function leafy(g, x, y, h, fill) {
    el("rect", { x: x - h * 0.03, y: y - h * 0.45, width: h * 0.06, height: h * 0.45, fill: "#8a9bb0", opacity: 0.55 }, g);
    el("ellipse", { cx: x, cy: y - h * 0.66, rx: h * 0.3, ry: h * 0.36, fill: fill }, g);
    el("ellipse", { cx: x - h * 0.17, cy: y - h * 0.52, rx: h * 0.2, ry: h * 0.22, fill: fill }, g);
    el("ellipse", { cx: x + h * 0.18, cy: y - h * 0.5, rx: h * 0.19, ry: h * 0.21, fill: fill }, g);
  }

  function draw(host, seed, opts) {
    var W = 1600, H = 900, rand = rng(seed), i;
    var horizon = opts.horizon;                       // y of the far hills' base
    var svg = el("svg", { viewBox: "0 0 " + W + " " + H, preserveAspectRatio: "xMidYMax slice" }, host);
    var defs = el("defs", {}, svg);

    var sky = el("linearGradient", { id: "sky" + seed, x1: 0, y1: 0, x2: 0, y2: 1 }, defs);
    el("stop", { offset: "0", "stop-color": "#ffffff" }, sky);
    el("stop", { offset: ".55", "stop-color": "#f1f7ff" }, sky);
    el("stop", { offset: "1", "stop-color": "#dcebff" }, sky);
    var sun = el("radialGradient", { id: "sun" + seed }, defs);
    el("stop", { offset: "0", "stop-color": "#fffdf2", "stop-opacity": "1" }, sun);
    el("stop", { offset: ".5", "stop-color": "#fff7dc", "stop-opacity": ".55" }, sun);
    el("stop", { offset: "1", "stop-color": "#ffffff", "stop-opacity": "0" }, sun);
    var water = el("linearGradient", { id: "water" + seed, x1: 0, y1: 0, x2: 0, y2: 1 }, defs);
    el("stop", { offset: "0", "stop-color": "#cfe3ff" }, water);
    el("stop", { offset: "1", "stop-color": "#8dbbff" }, water);
    var mist = el("linearGradient", { id: "mist" + seed, x1: 0, y1: 0, x2: 1, y2: 0 }, defs);
    el("stop", { offset: "0", "stop-color": "#fff", "stop-opacity": "0" }, mist);
    el("stop", { offset: ".5", "stop-color": "#fff", "stop-opacity": ".85" }, mist);
    el("stop", { offset: "1", "stop-color": "#fff", "stop-opacity": "0" }, mist);

    el("rect", { width: W, height: H, fill: "url(#sky" + seed + ")" }, svg);
    el("circle", { "class": "sun", cx: W * 0.72, cy: horizon - 120, r: 300, fill: "url(#sun" + seed + ")" }, svg);

    // Far hills, in the site's blues, fading forward.
    el("path", { d: ridge(rand, W, H, horizon, 150, 7), fill: "#dbe8fb" }, svg);
    el("path", { d: ridge(rand, W, H, horizon + 50, 130, 9), fill: "#c9dcf6" }, svg);
    el("rect", { "class": "mist", x: -200, y: horizon - 10, width: W + 400, height: 90, fill: "url(#mist" + seed + ")", opacity: 0.9 }, svg);

    // Far forest: small, pale, blue-green.
    var far = el("g", {}, svg), x;
    el("path", { d: ridge(rand, W, H, horizon + 120, 60, 12), fill: "#b9d3c9" }, far);
    for (x = -20; x < W + 20; x += 15 + rand() * 12) {
      if (Math.abs(x - W * 0.5) < 60) continue;       // leave the river's gap
      conifer(far, x, horizon + 108 + rand() * 26, 42 + rand() * 30, rand() < 0.5 ? "#a9c9be" : "#b4d0c4", false, rand);
    }
    el("rect", { "class": "mist b", x: -200, y: horizon + 70, width: W + 400, height: 80, fill: "url(#mist" + seed + ")", opacity: 0.75 }, svg);

    // The meadow, and the river winding through it toward the viewer.
    var ground = horizon + 110;
    el("path", { d: "M0," + H + " L0," + (ground + 20) + " Q" + W * 0.25 + "," + (ground - 16) + " " + W * 0.5 + "," + (ground + 6) +
      " T" + W + "," + (ground + 14) + " L" + W + "," + H + "Z", fill: "#d7ebd6" }, svg);
    var cx = W * 0.5;
    var river = "M" + (cx - 14) + "," + (ground + 2) +
      " C" + (cx - 90) + "," + (ground + 70) + " " + (cx + 190) + "," + (ground + 120) + " " + (cx + 70) + "," + (ground + 210) +
      " C" + (cx - 80) + "," + (ground + 300) + " " + (cx - 420) + "," + (ground + 330) + " " + (cx - 520) + "," + H +
      " L" + (cx + 240) + "," + H +
      " C" + (cx + 60) + "," + (ground + 360) + " " + (cx + 330) + "," + (ground + 290) + " " + (cx + 300) + "," + (ground + 200) +
      " C" + (cx + 280) + "," + (ground + 120) + " " + (cx + 20) + "," + (ground + 80) + " " + (cx + 14) + "," + (ground + 2) + "Z";
    el("path", { d: river, fill: "url(#water" + seed + ")" }, svg);
    // Light on the water: thin strokes that travel downstream.
    var lines = [
      "M" + cx + "," + (ground + 10) + " C" + (cx - 30) + "," + (ground + 80) + " " + (cx + 230) + "," + (ground + 130) + " " + (cx + 170) + "," + (ground + 215) + " C" + (cx + 80) + "," + (ground + 310) + " " + (cx - 200) + "," + (ground + 340) + " " + (cx - 260) + "," + H,
      "M" + (cx + 6) + "," + (ground + 16) + " C" + cx + "," + (ground + 90) + " " + (cx + 270) + "," + (ground + 140) + " " + (cx + 240) + "," + (ground + 225) + " C" + (cx + 190) + "," + (ground + 320) + " " + (cx - 40) + "," + (ground + 350) + " " + (cx - 60) + "," + H,
      "M" + (cx - 4) + "," + (ground + 22) + " C" + (cx - 50) + "," + (ground + 90) + " " + (cx + 200) + "," + (ground + 135) + " " + (cx + 120) + "," + (ground + 220) + " C" + (cx + 20) + "," + (ground + 310) + " " + (cx - 330) + "," + (ground + 345) + " " + (cx - 400) + "," + H
    ];
    for (i = 0; i < lines.length; i++) {
      el("path", { "class": "ripple" + (i % 2 ? " b" : ""), d: lines[i], fill: "none", stroke: "#ffffff", "stroke-width": 2 + i, "stroke-linecap": "round", opacity: 0.7 }, svg);
    }

    // Near forest on both banks: larger trees, greener, a few of them leafy.
    var near = el("g", {}, svg);
    for (x = -40; x < W + 40; x += 34 + rand() * 40) {
      var gap = Math.abs(x - (cx + 40));
      if (gap < 210) continue;
      var y = ground + 18 + rand() * 34, h = 64 + rand() * 84 + Math.min(gap, 600) * 0.07;
      var green = ["#8fbfa0", "#9cc9a8", "#7fb596", "#a8d0b0"][Math.floor(rand() * 4)];
      if (rand() < 0.22) leafy(near, x, y, h * 0.8, green); else conifer(near, x, y, h, green, rand() < 0.5, rand);
    }

    // Foreground meadow and flowers.
    el("path", { d: "M0," + H + " L0," + (H - 150) + " Q" + W * 0.14 + "," + (H - 215) + " " + W * 0.3 + "," + (H - 120) + " L" + W * 0.3 + "," + H + "Z", fill: "#c7e3c5" }, svg);
    el("path", { d: "M" + W + "," + H + " L" + W + "," + (H - 190) + " Q" + W * 0.84 + "," + (H - 250) + " " + W * 0.66 + "," + (H - 110) + " L" + W * 0.66 + "," + H + "Z", fill: "#c7e3c5" }, svg);
    var flowers = el("g", {}, svg), petals = ["#ffffff", "#ffd9e6", "#fff0a8", "#e3ecff", "#ffc4d8"];
    for (i = 0; i < opts.flowers; i++) {
      var left = rand() < 0.5;
      var fx = left ? rand() * W * 0.3 : W * 0.66 + rand() * W * 0.34;
      var edge = left ? (H - 150 - 55 * Math.sin(Math.PI * fx / (W * 0.3))) : (H - 180 - 50 * Math.sin(Math.PI * (fx - W * 0.66) / (W * 0.34)));
      var fy = edge + 26 + rand() * (H - edge - 30), size = 3 + (fy - edge) / 26 + rand() * 2.5;
      var f = el("g", { "class": "flower" }, flowers);
      f.style.animationDelay = (-rand() * 6).toFixed(1) + "s";
      el("path", { d: "M" + fx + "," + fy + " q" + (rand() * 6 - 3) + "," + (size * 2) + " 0," + (size * 4.2), stroke: "#86b98f", "stroke-width": Math.max(1, size * 0.22), fill: "none" }, f);
      var color = petals[Math.floor(rand() * petals.length)];
      for (var p = 0; p < 5; p++) {
        var a = p * Math.PI * 2 / 5;
        el("circle", { cx: fx + Math.cos(a) * size * 0.62, cy: fy + Math.sin(a) * size * 0.62, r: size * 0.52, fill: color }, f);
      }
      el("circle", { cx: fx, cy: fy, r: size * 0.36, fill: "#ffe27a" }, f);
    }
    // A last breath of mist low over the river.
    el("rect", { "class": "mist", x: -200, y: ground + 40, width: W + 400, height: 70, fill: "url(#mist" + seed + ")", opacity: 0.5 }, svg);
  }

  var a = document.getElementById("scene"), b = document.getElementById("scene2");
  if (a) draw(a, 7, { horizon: 520, flowers: 70 });
  if (b) draw(b, 23, { horizon: 400, flowers: 110 });
})();
