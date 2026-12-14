/* MCJarGuard interactive bubble field.
   Glossy bubbles drift upward, dodge the pointer, bump into each other and pop when clicked.
   Pauses in background tabs and draws a single still frame under prefers-reduced-motion. */
(() => {
  const canvas = document.getElementById("bubbles");
  if (!canvas || !canvas.getContext) return;
  const ctx = canvas.getContext("2d");
  const reduce = matchMedia("(prefers-reduced-motion: reduce)");
  const HUES = [
    [62, 232, 181],  // mint
    [63, 208, 247],  // aqua
    [120, 140, 255], // periwinkle
    [255, 211, 107], // sun
    [255, 107, 136], // coral (rare)
  ];
  const WEIGHTS = [5, 5, 3, 1.4, 0.8];
  let W = 0, H = 0, DPR = 1, bubbles = [], sparks = [], rings = [], running = false, last = 0;
  const pointer = { x: -9999, y: -9999, vx: 0, vy: 0, active: false, lastMove: 0 };
  let scrollV = 0, lastScroll = scrollY;

  // Pre-render one glossy sprite per hue; drawImage is far cheaper than gradients every frame.
  const sprites = HUES.map(([r, g, b]) => {
    const S = 256, c = document.createElement("canvas");
    c.width = c.height = S;
    const x = c.getContext("2d"), R = S / 2 - 4;
    const body = x.createRadialGradient(S * .38, S * .34, R * .1, S / 2, S / 2, R);
    body.addColorStop(0, `rgba(${r},${g},${b},.10)`);
    body.addColorStop(.72, `rgba(${r},${g},${b},.16)`);
    body.addColorStop(.93, `rgba(${r},${g},${b},.55)`);
    body.addColorStop(1, `rgba(${r},${g},${b},.05)`);
    x.fillStyle = body;
    x.beginPath(); x.arc(S / 2, S / 2, R, 0, Math.PI * 2); x.fill();
    // specular highlight
    const hl = x.createRadialGradient(S * .34, S * .3, 0, S * .34, S * .3, R * .42);
    hl.addColorStop(0, "rgba(255,255,255,.85)");
    hl.addColorStop(.35, "rgba(255,255,255,.25)");
    hl.addColorStop(1, "rgba(255,255,255,0)");
    x.fillStyle = hl;
    x.beginPath(); x.ellipse(S * .36, S * .32, R * .36, R * .26, -.6, 0, Math.PI * 2); x.fill();
    // small rim glint bottom-right
    x.strokeStyle = "rgba(255,255,255,.35)"; x.lineWidth = 5; x.lineCap = "round";
    x.beginPath(); x.arc(S / 2, S / 2, R * .8, .25, .85); x.stroke();
    return c;
  });

  const pickHue = () => {
    let t = Math.random() * WEIGHTS.reduce((a, b) => a + b, 0);
    for (let i = 0; i < WEIGHTS.length; i++) { if ((t -= WEIGHTS[i]) <= 0) return i; }
    return 0;
  };

  function make(x, y, r) {
    r = r || (14 + Math.pow(Math.random(), 2.2) * 70) * Math.min(1, .45 + W / 2000);
    return {
      x: x ?? Math.random() * W, y: y ?? Math.random() * H, r, r0: r,
      vx: (Math.random() - .5) * .2, vy: -(.15 + Math.random() * .35) * (40 / r) ** .35,
      hue: pickHue(), phase: Math.random() * Math.PI * 2, wob: .4 + Math.random() * .8,
      squish: 0, born: performance.now(), z: .55 + Math.random() * .45,
    };
  }

  function resize() {
    DPR = Math.min(devicePixelRatio || 1, 2);
    W = innerWidth; H = innerHeight;
    canvas.width = W * DPR; canvas.height = H * DPR;
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    const want = Math.round(Math.min(46, Math.max(16, (W * H) / 36000)));
    while (bubbles.length < want) bubbles.push(make());
    bubbles.length = want;
    if (!running) draw(performance.now());
  }

  function pop(b) {
    const [r, g, bl] = HUES[b.hue];
    const n = 10 + Math.round(b.r / 4);
    for (let i = 0; i < n; i++) {
      const a = (i / n) * Math.PI * 2 + Math.random() * .3, s = 1.5 + Math.random() * 3.2;
      sparks.push({ x: b.x + Math.cos(a) * b.r * .8, y: b.y + Math.sin(a) * b.r * .8,
        vx: Math.cos(a) * s, vy: Math.sin(a) * s, life: 1, size: 1.5 + Math.random() * 2.5, c: `${r},${g},${bl}` });
    }
    rings.push({ x: b.x, y: b.y, r: b.r, life: 1, c: `${r},${g},${bl}` });
    // respawn below the fold after a beat
    Object.assign(b, make(Math.random() * W, H + b.r0 + 40));
  }

  function step(dt) {
    const t = performance.now() / 1000;
    const pr = 150;
    // pointer speed decays when idle
    if (t * 1000 - pointer.lastMove > 120) { pointer.vx *= .9; pointer.vy *= .9; }
    for (const b of bubbles) {
      b.vy += (-(.18 + .3 * (30 / b.r0) ** .3) - b.vy) * .02;      // buoyancy toward terminal velocity
      b.vx += Math.sin(t * b.wob + b.phase) * .006;                // wobble
      b.vy += scrollV * .0035 * b.z;                               // parallax kick from scrolling
      if (pointer.active) {
        const dx = b.x - pointer.x, dy = b.y - pointer.y, d = Math.hypot(dx, dy), reach = pr + b.r;
        if (d < reach && d > .01) {
          const f = (1 - d / reach) ** 2 * 1.6;
          b.vx += (dx / d) * f + pointer.vx * .02 * f;
          b.vy += (dy / d) * f + pointer.vy * .02 * f;
          b.squish = Math.min(.22, b.squish + f * .05);
        }
      }
      b.vx *= .985; b.vy *= .985;
      b.x += b.vx * dt; b.y += b.vy * dt;
      b.squish *= .92;
      if (b.y < -b.r - 20) { Object.assign(b, make(Math.random() * W, H + b.r + 20, b.r0)); }
      if (b.y > H + b.r + 140) b.y = -b.r;
      if (b.x < -b.r) b.x = W + b.r; else if (b.x > W + b.r) b.x = -b.r;
    }
    // soft collisions
    for (let i = 0; i < bubbles.length; i++) {
      const a = bubbles[i];
      for (let j = i + 1; j < bubbles.length; j++) {
        const b = bubbles[j], dx = b.x - a.x, dy = b.y - a.y, min = (a.r + b.r) * .92;
        const d2 = dx * dx + dy * dy;
        if (d2 < min * min && d2 > .01) {
          const d = Math.sqrt(d2), push = (min - d) / min * .5, nx = dx / d, ny = dy / d;
          const ma = b.r / (a.r + b.r), mb = a.r / (a.r + b.r);
          a.vx -= nx * push * ma; a.vy -= ny * push * ma; b.vx += nx * push * mb; b.vy += ny * push * mb;
          a.squish = Math.min(.18, a.squish + push * .2); b.squish = Math.min(.18, b.squish + push * .2);
        }
      }
    }
    scrollV *= .9;
    for (const s of sparks) { s.x += s.vx * dt; s.y += s.vy * dt; s.vy += .04 * dt; s.vx *= .97; s.life -= .022 * dt; }
    sparks = sparks.filter(s => s.life > 0);
    for (const r of rings) { r.r += 2.2 * dt; r.life -= .035 * dt; }
    rings = rings.filter(r => r.life > 0);
  }

  function draw(now) {
    ctx.clearRect(0, 0, W, H);
    // two slow aurora glows behind everything
    const t = now / 1000;
    for (const [cx, cy, rad, col] of [
      [W * (.22 + .06 * Math.sin(t * .11)), H * (.18 + .05 * Math.cos(t * .13)), Math.max(W, H) * .55, "62,232,181"],
      [W * (.85 + .05 * Math.cos(t * .09)), H * (.7 + .06 * Math.sin(t * .1)), Math.max(W, H) * .5, "92,110,255"],
    ]) {
      const g = ctx.createRadialGradient(cx, cy, 0, cx, cy, rad);
      g.addColorStop(0, `rgba(${col},.13)`); g.addColorStop(1, `rgba(${col},0)`);
      ctx.fillStyle = g; ctx.fillRect(0, 0, W, H);
    }
    for (const b of bubbles) {
      const sq = b.squish, sp = Math.hypot(b.vx, b.vy);
      const ang = Math.atan2(b.vy, b.vx);
      const stretch = 1 + Math.min(.12, sp * .03) + sq * .5, flat = 1 - Math.min(.1, sp * .025) - sq * .35;
      ctx.save();
      ctx.globalAlpha = (.55 + .45 * b.z) * (W < 760 ? .7 : 1);
      ctx.translate(b.x, b.y);
      ctx.rotate(ang);
      ctx.scale(stretch, flat);
      ctx.rotate(-ang);
      const d = b.r * 2;
      ctx.drawImage(sprites[b.hue], -b.r, -b.r, d, d);
      ctx.restore();
    }
    ctx.globalAlpha = 1;
    for (const r of rings) {
      ctx.strokeStyle = `rgba(${r.c},${r.life * .6})`; ctx.lineWidth = 2.5 * r.life;
      ctx.beginPath(); ctx.arc(r.x, r.y, r.r, 0, Math.PI * 2); ctx.stroke();
    }
    for (const s of sparks) {
      ctx.fillStyle = `rgba(${s.c},${Math.max(0, s.life)})`;
      ctx.beginPath(); ctx.arc(s.x, s.y, s.size * s.life + .3, 0, Math.PI * 2); ctx.fill();
    }
  }

  function loop(now) {
    if (!running) return;
    const dt = Math.min(3, (now - last) / 16.667 || 1);
    last = now;
    step(dt); draw(now);
    requestAnimationFrame(loop);
  }
  function start() {
    if (running || reduce.matches || document.hidden) return;
    running = true; last = performance.now(); requestAnimationFrame(loop);
  }
  function stop() { running = false; }

  addEventListener("resize", resize, { passive: true });
  addEventListener("pointermove", e => {
    const now = performance.now(), dtm = Math.max(8, now - pointer.lastMove);
    if (pointer.active) { pointer.vx = (e.clientX - pointer.x) / dtm * 16; pointer.vy = (e.clientY - pointer.y) / dtm * 16; }
    pointer.x = e.clientX; pointer.y = e.clientY; pointer.active = true; pointer.lastMove = now;
  }, { passive: true });
  document.addEventListener("pointerleave", () => { pointer.active = false; });
  addEventListener("blur", () => { pointer.active = false; });
  addEventListener("scroll", () => { scrollV += (scrollY - lastScroll) * .6; lastScroll = scrollY; }, { passive: true });
  addEventListener("pointerdown", e => {
    if (e.target.closest("a, button, input, summary, pre, code, img, label, [data-nopop]")) return;
    let best = null, bd = Infinity;
    for (const b of bubbles) {
      const d = Math.hypot(b.x - e.clientX, b.y - e.clientY) - b.r;
      if (d < bd) { bd = d; best = b; }
    }
    if (best && bd < 24) pop(best);
    else if (!reduce.matches) for (let i = 0; i < 3; i++) {
      const nb = make(e.clientX + (Math.random() - .5) * 30, e.clientY + (Math.random() - .5) * 30, 10 + Math.random() * 18);
      nb.vy = -1.5 - Math.random(); nb.vx = (Math.random() - .5) * 2; bubbles.push(nb);
      if (bubbles.length > 70) bubbles.shift();
    }
    if (!running) draw(performance.now());
  });
  document.addEventListener("visibilitychange", () => (document.hidden ? stop() : start()));
  reduce.addEventListener?.("change", () => (reduce.matches ? stop() : start()));

  resize();
  start();
})();
