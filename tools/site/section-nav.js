// Highlights the page's section menu entry for the section currently on screen.
(function () {
  var links = document.querySelectorAll('.section-nav a[href^="#"]');
  if (!links.length || !('IntersectionObserver' in window)) return;

  var byId = {};
  var sections = [];
  links.forEach(function (a) {
    var el = document.getElementById(a.getAttribute('href').slice(1));
    if (el) { byId[el.id] = a; sections.push(el); }
  });

  function setCurrent(id) {
    links.forEach(function (a) { a.removeAttribute('aria-current'); });
    if (id && byId[id]) byId[id].setAttribute('aria-current', 'true');
  }

  // A section counts as current once its top passes 30% down the viewport.
  function update() {
    var line = window.innerHeight * 0.3;
    var current = null;
    sections.forEach(function (el) {
      if (el.getBoundingClientRect().top <= line) current = el.id;
    });
    setCurrent(current);
  }

  var observer = new IntersectionObserver(update, { rootMargin: '0px 0px -70% 0px' });
  sections.forEach(function (el) { observer.observe(el); });
  window.addEventListener('scroll', update, { passive: true });
  update();
})();
