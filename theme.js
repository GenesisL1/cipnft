/* Shared appearance controls for the portal and dynamically rendered workspaces. */
(function () {
  "use strict";
  const root = document.documentElement;
  const key = "cipnft-theme";
  let media = null;
  try { if (typeof window.matchMedia === "function") media = window.matchMedia("(prefers-color-scheme: dark)"); } catch (_) {}
  const valid = value => value === "light" || value === "dark";
  let preference = null;
  try {
    const stored = window.localStorage.getItem(key);
    if (valid(stored)) preference = stored;
  } catch (_) {}

  function systemTheme() { return media && media.matches ? "dark" : "light"; }
  function currentTheme() { return root.getAttribute("data-theme") === "dark" ? "dark" : "light"; }

  function icon(theme) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.7");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    if (theme === "dark") {
      const p = document.createElementNS(ns, "path");
      p.setAttribute("d", "M20.5 14.5A8.8 8.8 0 0 1 9.5 3.5a8.8 8.8 0 1 0 11 11Z");
      svg.append(p);
    } else {
      const c = document.createElementNS(ns, "circle");
      c.setAttribute("cx", "12"); c.setAttribute("cy", "12"); c.setAttribute("r", "4");
      const p = document.createElementNS(ns, "path");
      p.setAttribute("d", "M12 2v2M12 20v2M2 12h2M20 12h2M4.93 4.93l1.42 1.42M17.65 17.65l1.42 1.42M4.93 19.07l1.42-1.42M17.65 6.35l1.42-1.42");
      svg.append(c, p);
    }
    return svg;
  }

  // The visible label is the current theme, so the accessible name starts with it (WCAG 2.5.3)
  // and says what the button does; a pressed state would contradict the changing label.
  function renderButton(button) {
    const theme = currentTheme();
    const next = theme === "dark" ? "light" : "dark";
    const label = document.createElement("span");
    label.className = "theme-toggle-label";
    label.textContent = theme === "dark" ? "Dark" : "Light";
    button.setAttribute("aria-label", label.textContent + " theme, switch to " + next);
    button.removeAttribute("aria-pressed");
    button.title = "Switch to " + next + " theme";
    button.replaceChildren(icon(theme), label);
  }

  function apply(theme) {
    root.setAttribute("data-theme", theme);
    root.style.colorScheme = theme;
    const themeMeta = document.querySelector('meta[name="theme-color"]');
    if (themeMeta) themeMeta.setAttribute("content", theme === "dark" ? "#0b1424" : "#ffffff");
    document.querySelectorAll(".theme-toggle").forEach(renderButton);
    document.dispatchEvent(new CustomEvent("cipnft:themechange", { detail: { theme: theme } }));
  }

  function setTheme(theme) {
    if (!valid(theme)) return;
    preference = theme;
    try { window.localStorage.setItem(key, theme); } catch (_) {}
    apply(theme);
  }

  function makeButton() {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "theme-toggle";
    renderButton(button);
    button.addEventListener("click", () => setTheme(currentTheme() === "dark" ? "light" : "dark"));
    return button;
  }

  function mount() {
    document.querySelectorAll(".portal-header > .portal-container, .site-header .header-tools").forEach(host => {
      if (host.querySelector(".theme-toggle")) return;
      const button = makeButton();
      if (host.classList.contains("header-tools")) host.prepend(button);
      else host.insertBefore(button, host.querySelector(".portal-header-cta, .front-mobile-nav"));
    });
  }

  apply(preference || systemTheme());
  mount();
  // The wallet header replaces its children after network/account updates.
  const observer = new MutationObserver(mount);
  observer.observe(document.body, { childList: true, subtree: true });

  function followSystem() { if (!preference) apply(systemTheme()); }
  if (media) {
    if (typeof media.addEventListener === "function") media.addEventListener("change", followSystem);
    else if (typeof media.addListener === "function") media.addListener(followSystem);
  }
  window.addEventListener("storage", event => {
    if (event.key !== key && event.key !== null) return;
    preference = valid(event.newValue) ? event.newValue : null;
    apply(preference || systemTheme());
  });

  window.CIPNFTTheme = Object.freeze({
    get: currentTheme,
    set: setTheme,
    reset: function () {
      preference = null;
      try { window.localStorage.removeItem(key); } catch (_) {}
      apply(systemTheme());
    }
  });
})();
