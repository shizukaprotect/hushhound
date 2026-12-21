// hushhound site: copy buttons, install tabs, mobile menu, rule search. No dependencies.
(() => {
  document.querySelectorAll(".code .copy").forEach((b) => {
    b.addEventListener("click", async () => {
      const text = b.parentElement.querySelector("code").innerText;
      try {
        await navigator.clipboard.writeText(text);
        b.textContent = "Copied";
      } catch {
        b.textContent = "Select and copy";
      }
      setTimeout(() => (b.textContent = "Copy"), 1600);
    });
  });

  document.querySelectorAll('[role="tablist"]').forEach((list) => {
    const tabs = [...list.querySelectorAll('[role="tab"]')];
    const select = (t) => {
      tabs.forEach((x) => {
        const on = x === t;
        x.setAttribute("aria-selected", on);
        x.tabIndex = on ? 0 : -1;
        document.getElementById(x.getAttribute("aria-controls")).hidden = !on;
      });
    };
    tabs.forEach((t, i) => {
      t.addEventListener("click", () => select(t));
      t.addEventListener("keydown", (e) => {
        const d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
        if (!d) return;
        const n = tabs[(i + d + tabs.length) % tabs.length];
        select(n);
        n.focus();
      });
    });
    // open the tab for the visitor's system
    const p = (navigator.userAgentData?.platform || navigator.platform || "").toLowerCase();
    const want = p.includes("win") ? "Windows" : p.includes("linux") ? "Linux" : p.includes("mac") ? "macOS" : "";
    const t = tabs.find((x) => x.textContent === want);
    if (t) select(t);
  });

  const menu = document.querySelector(".menu");
  if (menu) {
    menu.addEventListener("click", () => {
      const open = menu.getAttribute("aria-expanded") !== "true";
      menu.setAttribute("aria-expanded", open);
      document.body.classList.toggle("nav-open", open);
    });
  }

  const table = document.getElementById("rules");
  if (table) {
    const q = document.getElementById("q");
    const count = document.getElementById("count");
    const chips = [...document.querySelectorAll(".chip")];
    const rows = [...table.tBodies[0].rows];
    let sev = "all";
    const apply = () => {
      const words = q.value.toLowerCase().split(/\s+/).filter(Boolean);
      let n = 0;
      rows.forEach((r) => {
        const show = (sev === "all" || r.dataset.sev === sev) && words.every((w) => r.dataset.text.includes(w));
        r.hidden = !show;
        n += show;
      });
      count.textContent = n === 1 ? "1 rule" : n + " rules";
    };
    q.addEventListener("input", apply);
    chips.forEach((c) =>
      c.addEventListener("click", () => {
        sev = c.dataset.sev;
        chips.forEach((x) => x.setAttribute("aria-pressed", x === c));
        apply();
      })
    );
    const h = new URLSearchParams(location.search).get("q");
    if (h) {
      q.value = h;
      apply();
    }
  }
})();
