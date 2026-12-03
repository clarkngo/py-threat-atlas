// Fills in the GitHub star count in the header. The count is cached for an
// hour per browser to stay well under GitHub's unauthenticated API limit
// (60 requests/hour per IP). If the request fails, the link just says "GitHub".
(function () {
  var REPO = 'clarkngo/py-threat-atlas';
  var KEY = 'pythreatatlas-stars';
  var MAX_AGE = 60 * 60 * 1000;

  function format(n) {
    if (n >= 1000) return (n / 1000).toFixed(n >= 10000 ? 0 : 1).replace(/\.0$/, '') + 'k';
    return String(n);
  }

  function show(n) {
    document.querySelectorAll('.gh-stars').forEach(function (a) {
      var count = a.querySelector('.gh-count');
      a.querySelector('.gh-n').textContent = format(n);
      count.hidden = false;
      a.setAttribute('aria-label', 'Py-Threat-Atlas on GitHub, ' + n + (n === 1 ? ' star' : ' stars'));
    });
  }

  var cached = null;
  try { cached = JSON.parse(localStorage.getItem(KEY)); } catch (e) {}
  if (cached && typeof cached.n === 'number') {
    show(cached.n);
    if (Date.now() - cached.t < MAX_AGE) return;
  }

  fetch('https://api.github.com/repos/' + REPO, { headers: { Accept: 'application/vnd.github+json' } })
    .then(function (r) { return r.ok ? r.json() : Promise.reject(r.status); })
    .then(function (data) {
      var n = data.stargazers_count;
      if (typeof n !== 'number') return;
      show(n);
      try { localStorage.setItem(KEY, JSON.stringify({ n: n, t: Date.now() })); } catch (e) {}
    })
    .catch(function () {});
})();
