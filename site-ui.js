/* LedgerWell site UI: progressive G/C/D fold panels, real screenshot lightbox.
   Zero external requests. Preserves innerText and programmatic .click() on folded controls. */
(function () {
  'use strict';

  document.documentElement.classList.add('js-enabled');

  var originalTabIndex = new WeakMap();

  function setPanelTabbability(panel, open) {
    var nodes = panel.querySelectorAll('a[href], button, input, select, textarea, [tabindex]');
    for (var i = 0; i < nodes.length; i++) {
      var el = nodes[i];
      if (open) {
        if (originalTabIndex.has(el)) {
          var prev = originalTabIndex.get(el);
          if (prev === null) el.removeAttribute('tabindex');
          else el.setAttribute('tabindex', prev);
          originalTabIndex.delete(el);
        }
      } else {
        if (!originalTabIndex.has(el)) {
          originalTabIndex.set(el, el.hasAttribute('tabindex') ? el.getAttribute('tabindex') : null);
        }
        el.setAttribute('tabindex', '-1');
      }
    }
  }

  function getWrapPanel(wrap) {
    var btn = wrap.querySelector('.fold-toggle');
    var panel = null;
    if (btn) {
      var id = btn.getAttribute('aria-controls');
      if (id) panel = document.getElementById(id);
    }
    if (!panel) panel = wrap.querySelector('.fold-panel');
    return { btn: btn, panel: panel };
  }

  function setFoldOpen(wrap, open) {
    var parts = getWrapPanel(wrap);
    var btn = parts.btn;
    var panel = parts.panel;
    if (!panel) return;
    panel.classList.toggle('open', open);
    panel.style.maxHeight = open ? 'none' : '0px';
    if (btn) {
      btn.setAttribute('aria-expanded', open ? 'true' : 'false');
      var state = btn.querySelector('.fold-toggle-state');
      if (state) state.textContent = open ? 'Hide' : 'Show';
    }
    setPanelTabbability(panel, open);
  }

  function isFoldOpen(wrap) {
    var panel = getWrapPanel(wrap).panel;
    return !!(panel && panel.classList.contains('open'));
  }

  var foldWraps = Array.prototype.slice.call(document.querySelectorAll('.fold-wrap'));

  foldWraps.forEach(function (wrap) {
    setFoldOpen(wrap, false);
    var btn = getWrapPanel(wrap).btn;
    if (btn) {
      btn.addEventListener('click', function () {
        setFoldOpen(wrap, !isFoldOpen(wrap));
      });
    }
  });

  function setAllFolds(open) {
    foldWraps.forEach(function (wrap) { setFoldOpen(wrap, open); });
  }

  document.querySelectorAll('[data-fold-all]').forEach(function (b) {
    b.addEventListener('click', function () {
      setAllFolds(b.getAttribute('data-fold-all') === 'open');
    });
  });

  function openPanelAndAncestors(panel) {
    var cur = panel;
    while (cur) {
      var wrap = cur.closest('.fold-wrap');
      if (wrap && !isFoldOpen(wrap)) setFoldOpen(wrap, true);
      var parentPanel = cur.parentElement ? cur.parentElement.closest('.fold-panel') : null;
      cur = parentPanel;
    }
  }

  function openForTargetEl(el) {
    if (!el) return false;
    var opened = false;
    if (el.classList && el.classList.contains('fold-panel')) {
      openPanelAndAncestors(el);
      opened = true;
    }
    var p = el.closest ? el.closest('.fold-panel') : null;
    while (p) {
      openPanelAndAncestors(p);
      opened = true;
      p = p.parentElement ? p.parentElement.closest('.fold-panel') : null;
    }
    return opened;
  }

  function openForHash(hash) {
    if (!hash || hash.charAt(0) !== '#' || hash.length < 2) return false;
    var id = hash.slice(1);
    try { id = decodeURIComponent(id); } catch (_) {}
    var target = document.getElementById(id);
    return openForTargetEl(target);
  }

  document.addEventListener('click', function (e) {
    var t = e.target;
    if (!t) return;
    if (t.nodeType !== 1) t = t.parentElement;
    if (!t || typeof t.closest !== 'function') return;

    // Verifier jump buttons: reveal the Governance offline verifier fold before verifier.js scrolls.
    if (t.closest('[data-gov-jump]')) {
      var lwg = document.getElementById('lwg-verifier');
      if (lwg) openForTargetEl(lwg);
      return;
    }

    var a = t.closest('a[href]');
    if (!a) return;
    var href = a.getAttribute('href') || '';
    var hash = '';
    if (href.charAt(0) === '#') {
      hash = href;
    } else if (href.indexOf('index.html#') === 0 && /(\/index\.html|\/)$/.test(window.location.pathname)) {
      hash = href.slice('index.html'.length);
    }
    if (hash) openForHash(hash);
  }, true);

  window.addEventListener('hashchange', function () {
    openForHash(window.location.hash);
  });

  if (window.location.hash) {
    if (openForHash(window.location.hash)) {
      window.requestAnimationFrame(function () {
        var id = window.location.hash.slice(1);
        try { id = decodeURIComponent(id); } catch (_) {}
        var el = document.getElementById(id);
        if (el && el.scrollIntoView) el.scrollIntoView({ block: 'start' });
      });
    }
  }

  var savedPrintStates = null;
  window.addEventListener('beforeprint', function () {
    savedPrintStates = foldWraps.map(function (wrap) { return isFoldOpen(wrap); });
    setAllFolds(true);
  });
  window.addEventListener('afterprint', function () {
    if (!savedPrintStates) return;
    foldWraps.forEach(function (wrap, i) { setFoldOpen(wrap, savedPrintStates[i]); });
    savedPrintStates = null;
  });

  // ---------------- Screenshot lightbox ----------------
  var lightbox = document.getElementById('lightbox');
  var lbImg = document.getElementById('lightbox-img');
  var lbCaption = document.getElementById('lightbox-caption');
  var lastFocus = null;

  function captionFor(trigger, img) {
    var card = trigger.closest('.shot-card, .lp-gallery-item, .os-card-shot, .hero-shot, .lp-hero-screenshot');
    if (card) {
      var cap = card.querySelector('.shot-caption');
      if (cap) {
        var h = cap.querySelector('h4');
        var p = cap.querySelector('p');
        if (h && p) return h.textContent.trim() + ' — ' + p.textContent.trim();
        return cap.textContent.trim();
      }
    }
    return img.alt || '';
  }

  function openLightbox(trigger) {
    if (!lightbox || !lbImg) return;
    var img = (trigger.tagName === 'IMG') ? trigger : trigger.querySelector('img');
    if (!img) return;
    lastFocus = trigger;
    lbImg.src = img.currentSrc || img.src || img.getAttribute('src');
    lbImg.alt = img.alt || 'Console screenshot';
    if (lbCaption) lbCaption.textContent = captionFor(trigger, img);
    lightbox.hidden = false;
    document.body.classList.add('lightbox-open');
    var closeBtn = lightbox.querySelector('.lightbox-close');
    if (closeBtn) {
      try { closeBtn.focus({ preventScroll: true }); } catch (_) { closeBtn.focus(); }
    }
  }

  function closeLightbox() {
    if (!lightbox || lightbox.hidden) return;
    lightbox.hidden = true;
    document.body.classList.remove('lightbox-open');
    if (lbImg) lbImg.removeAttribute('src');
    if (lastFocus && typeof lastFocus.focus === 'function') {
      try { lastFocus.focus({ preventScroll: true }); } catch (_) { lastFocus.focus(); }
    }
    lastFocus = null;
  }

  document.addEventListener('click', function (e) {
    var t = e.target;
    if (!t) return;
    if (t.nodeType !== 1) t = t.parentElement;
    if (!t || typeof t.closest !== 'function') return;

    if (t.closest('[data-lightbox-close]')) {
      closeLightbox();
      return;
    }
    var trigger = t.closest('[data-lightbox]');
    if (trigger) openLightbox(trigger);
  });

  document.addEventListener('keydown', function (e) {
    if (!lightbox || lightbox.hidden) return;
    if (e.key === 'Escape' || e.key === 'Esc') {
      e.preventDefault();
      closeLightbox();
    } else if (e.key === 'Tab') {
      var closeBtn = lightbox.querySelector('.lightbox-close');
      if (closeBtn) {
        e.preventDefault();
        closeBtn.focus();
      }
    }
  });
})();

/* Proof teaser deep-links: select the matching real verifier preset as the anchor scrolls to it. */
(function () {
  document.addEventListener('click', function (e) {
    var trigger = e.target && e.target.closest ? e.target.closest('[data-proof-preset]') : null;
    if (!trigger) return;
    var key = trigger.getAttribute('data-proof-preset');
    var presetBtn = document.getElementById('preset-' + key);
    if (presetBtn) {
      // Defer so the default anchor navigation (#verifier) proceeds; the preset's own handler loads + verifies.
      setTimeout(function () { presetBtn.click(); }, 0);
    }
  });
})();
