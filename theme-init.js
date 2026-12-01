/* Resolve the preferred appearance before the first paint. */
(function () {
  "use strict";
  var theme = null;
  try { theme = window.localStorage.getItem("cipnft-theme"); } catch (_) {}
  if (theme !== "light" && theme !== "dark") {
    theme = "light";
    try {
      if (window.matchMedia("(prefers-color-scheme: dark)").matches) theme = "dark";
    } catch (_) {}
  }
  document.documentElement.setAttribute("data-theme", theme);
  document.documentElement.style.colorScheme = theme;
  var themeMeta = document.querySelector('meta[name="theme-color"]');
  if (themeMeta) themeMeta.setAttribute("content", theme === "dark" ? "#0b1424" : "#ffffff");
})();
