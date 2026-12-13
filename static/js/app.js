/* Snake Eyes front-end behaviour: mobile sidebar, UTC clock, eye tracking. */
(() => {
  "use strict";
  const body = document.body;
  const toggle = document.querySelector("[data-sidebar-toggle]");
  const scrim = document.querySelector("[data-sidebar-close]");

  function setSidebar(open) {
    body.classList.toggle("sidebar-open", open);
    if (toggle) toggle.setAttribute("aria-expanded", String(open));
    if (scrim) scrim.hidden = !open;
  }
  if (toggle) toggle.addEventListener("click", () => setSidebar(!body.classList.contains("sidebar-open")));
  if (scrim) scrim.addEventListener("click", () => setSidebar(false));
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && body.classList.contains("sidebar-open")) {
      setSidebar(false);
      if (toggle) toggle.focus();
    }
  });

  // UTC clock in the top bar (the server stores and shows all times in UTC).
  const clock = document.querySelector("[data-utc-clock]");
  if (clock) {
    const tick = () => { clock.textContent = new Date().toISOString().slice(11, 19); };
    tick();
    setInterval(tick, 1000);
  }

  // The eye's iris follows the pointer a little. Skipped for reduced-motion users.
  const iris = document.getElementById("eyeIris");
  const stage = iris ? iris.closest(".eye-stage") : null;
  if (iris && stage && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    window.addEventListener("pointermove", (event) => {
      const box = stage.getBoundingClientRect();
      const dx = (event.clientX - (box.left + box.width / 2)) / window.innerWidth;
      const dy = (event.clientY - (box.top + box.height / 2)) / window.innerHeight;
      const x = Math.max(-1, Math.min(1, dx * 2.4)) * 16;
      const y = Math.max(-1, Math.min(1, dy * 2.4)) * 6;
      iris.style.transform = `translate(${x.toFixed(1)}px, ${y.toFixed(1)}px)`;
    }, { passive: true });
  }
})();

// "Print / Save as PDF" buttons (no inline scripts needed).
document.querySelectorAll("[data-print]").forEach((button) => {
  button.addEventListener("click", () => window.print());
});
