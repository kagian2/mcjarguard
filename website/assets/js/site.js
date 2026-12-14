/* Small progressive enhancements: menu, scroll reveal, screenshot tilt, tabs, copy buttons. */
(() => {
  document.documentElement.classList.add("js");
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches || /[?&]static\b/.test(location.search);

  // mobile menu
  const nav = document.querySelector(".nav"), mb = document.querySelector(".menu-btn");
  mb?.addEventListener("click", () => {
    const open = nav.classList.toggle("open");
    mb.setAttribute("aria-expanded", open);
  });

  // reveal: content is visible by default; only elements below the fold get the pre state
  const els = [...document.querySelectorAll(".reveal")];
  if ("IntersectionObserver" in window && !reduce) {
    const io = new IntersectionObserver(entries => {
      for (const e of entries) if (e.isIntersecting) { e.target.classList.remove("pre"); io.unobserve(e.target); }
    }, { rootMargin: "0px 0px -8% 0px" });
    for (const el of els) {
      if (el.getBoundingClientRect().top > innerHeight * .92) { el.classList.add("pre"); io.observe(el); }
    }
  }

  // screenshot tilt follows the pointer
  if (!reduce && matchMedia("(pointer: fine)").matches) {
    for (const frame of document.querySelectorAll(".shot-frame")) {
      const base = getComputedStyle(frame);
      const ry0 = parseFloat(base.getPropertyValue("--ry")) || -9, rx0 = parseFloat(base.getPropertyValue("--rx")) || 4;
      const host = frame.closest(".shot");
      host.addEventListener("pointermove", e => {
        const r = host.getBoundingClientRect();
        const px = (e.clientX - r.left) / r.width - .5, py = (e.clientY - r.top) / r.height - .5;
        frame.style.setProperty("--ry", `${px * 14}deg`);
        frame.style.setProperty("--rx", `${-py * 10}deg`);
      });
      host.addEventListener("pointerleave", () => {
        frame.style.setProperty("--ry", `${ry0}deg`);
        frame.style.setProperty("--rx", `${rx0}deg`);
      });
    }
  }

  // tabs (download page)
  for (const list of document.querySelectorAll("[role=tablist]")) {
    const tabs = [...list.querySelectorAll("[role=tab]")];
    const select = t => {
      for (const x of tabs) {
        const on = x === t;
        x.setAttribute("aria-selected", on); x.tabIndex = on ? 0 : -1;
        document.getElementById(x.getAttribute("aria-controls")).hidden = !on;
      }
    };
    tabs.forEach((t, i) => {
      t.addEventListener("click", () => select(t));
      t.addEventListener("keydown", e => {
        const d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
        if (d) { const n = tabs[(i + d + tabs.length) % tabs.length]; select(n); n.focus(); }
      });
    });
    const hash = tabs.find(t => location.hash === "#" + t.id);
    if (hash) select(hash);
  }

  // copy buttons on code blocks
  for (const pre of document.querySelectorAll(".copy pre")) {
    const b = document.createElement("button");
    b.type = "button"; b.textContent = "Copy";
    b.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(pre.innerText.trim());
        b.textContent = "Copied"; b.classList.add("done");
      } catch { b.textContent = "Select and copy"; }
      setTimeout(() => { b.textContent = "Copy"; b.classList.remove("done"); }, 1600);
    });
    pre.parentElement.appendChild(b);
  }

  for (const y of document.querySelectorAll("[data-year]")) y.textContent = new Date().getFullYear();
})();
