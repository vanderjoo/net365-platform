/* Shows the Net365 welcome card when the server has something new to say, after the customer signs in. */
(function () {
  'use strict';
  var tries = 0, timer = null, done = false;
  function el(tag, css, text) { var n = document.createElement(tag); n.style.cssText = css; if (text) n.textContent = text; return n; }
  function show(d) {
    var box = el('div', 'position:fixed;right:12px;bottom:calc(84px + env(safe-area-inset-bottom));width:min(360px,calc(100vw - 24px));z-index:9500;' +
      'background:#fff;color:#0f172a;border:1px solid #e2e8f0;border-top:4px solid #ff6a1a;border-radius:16px;padding:18px;' +
      'box-shadow:0 18px 50px rgba(15,23,42,.25);font:14px/1.55 system-ui,sans-serif;text-align:left;');
    box.setAttribute('role', 'status');
    box.appendChild(el('div', 'font-weight:800;font-size:17px;margin-bottom:2px;', 'Welcome' + (d.name ? ', ' + d.name : '') + '!'));
    if (d.occasion) box.appendChild(el('div', 'font-weight:600;color:#c2410c;', d.occasion + '.'));
    d.tips.forEach(function (t) { box.appendChild(el('p', 'margin:10px 0 0;', t)); });
    var ok = el('button', 'margin-top:14px;width:100%;padding:11px;border:0;border-radius:10px;background:#ff6a1a;color:#fff;font:700 14px system-ui,sans-serif;cursor:pointer;', 'Got it');
    ok.type = 'button';
    ok.addEventListener('click', function () { box.remove(); });
    box.appendChild(ok);
    document.body.appendChild(box);
  }

  function check() {
    if (done || document.hidden) return;
    if (++tries > 40) clearInterval(timer);   // stop asking after about 5 minutes signed out
    fetch('/api/welcome', { credentials: 'include' }).then(function (r) {
      if (r.status === 404) clearInterval(timer);
      return r.ok ? r.json() : null;
    }).then(function (d) {
      if (done || !d || !d.success) return;
      done = true; clearInterval(timer);
      if (d.show) show(d);
    }).catch(function () {});
  }
  timer = setInterval(check, 8000);   // also catches a sign-in that happens without a page reload
  check();
})();
