(function () {
  try {
    if (localStorage.getItem("clickguard-theme") === "light") {
      document.documentElement.dataset.theme = "light";
    }
  } catch (_) {}
})();
