// Light/dark toggle. The choice is saved in localStorage ('theme'); with no saved
// choice the page follows prefers-color-scheme. An inline script in <head> applies
// the saved choice before first paint.
(function () {
  var root = document.documentElement;
  var media = window.matchMedia('(prefers-color-scheme: dark)');
  function current() { return root.dataset.theme || (media.matches ? 'dark' : 'light'); }
  document.querySelectorAll('.theme-toggle').forEach(function (btn) {
    function label() { btn.setAttribute('aria-label', current() === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'); }
    label();
    btn.addEventListener('click', function () {
      var next = current() === 'dark' ? 'light' : 'dark';
      root.dataset.theme = next;
      try { localStorage.setItem('theme', next); } catch (e) {}
      label();
    });
    media.addEventListener('change', label);
  });
})();
