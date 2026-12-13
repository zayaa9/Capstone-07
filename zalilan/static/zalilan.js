/* «Залилан шалгах» — хуудасны үйлдлүүд (Тэнцвэр апп-аас) */
{
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];

/* data-confirm маягтыг аппын app.js шалгана. Өнгөний горимыг апп системийн тохиргооноос авна. */

/* ---------- Залилан шалгах ---------- */
const scForm = $('#scform');
if (scForm) {
  const sc = $('.sc'), kindIn = $('#sckind'), field = $('#scfield'), inp = $('#scq'), msg = $('#scmsg');
  const hint = $('#scqrhint'), qrBox = $('#scqrbox'), qrIn = $('#scqr'), DEF_PH = 'Дугаар, данс эсвэл холбоос оруулна уу';
  const setMode = (kind, el) => {
    const isMsg = kind === 'message';
    kindIn.value = kind || 'auto';
    field.classList.toggle('is-msg', isMsg);
    inp.disabled = isMsg; msg.disabled = !isMsg;
    if (!isMsg) { inp.placeholder = (el && el.dataset.ph) || DEF_PH; inp.inputMode = (el && el.dataset.im) || 'text'; }
    $$('[data-kind]', scForm).forEach(c => { const on = c.dataset.kind === kind; c.classList.toggle('on', on); c.setAttribute('aria-pressed', on); });
    if (qrBox) qrBox.hidden = kind !== 'qr';
    history.replaceState(null, '', kind && kind !== 'auto' ? '?k=' + kind : location.pathname);
    if (kind !== 'qr') (isMsg ? msg : inp).focus({ preventScroll: true });
  };
  $$('[data-kind]', scForm).forEach(c => c.addEventListener('click', e => {
    e.preventDefault();
    const k = c.dataset.kind;
    if (kindIn.value === k && k !== 'qr') return setMode('auto');
    setMode(k, c);
  }));
  const showLoading = () => {
    sc.classList.add('is-loading');
    const l = $('.sl'); if (l) { l.hidden = false; l.scrollIntoView({ block: 'center' }); }
  };
  let sending = false;
  scForm.addEventListener('submit', e => {
    const box = kindIn.value === 'message' ? msg : inp;
    if (!box.value.trim()) { e.preventDefault(); box.focus(); return; }
    if (sending) return;
    e.preventDefault(); sending = true; showLoading();
    const slow = matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 650;
    setTimeout(() => HTMLFormElement.prototype.submit.call(scForm), slow);
  });
  $$('form.sc-exf').forEach(f => f.addEventListener('submit', showLoading));
  addEventListener('pageshow', e => { if (e.persisted) { sending = false; sc.classList.remove('is-loading'); const l = $('.sl'); if (l) l.hidden = true; } });
  // QR унших: BarcodeDetector → эс бөгөөс jsQR
  let jsqr;
  const loadJsQR = () => jsqr || (jsqr = new Promise((ok, no) => {
    const s = document.createElement('script'); s.src = scForm.dataset.jsqr; s.onload = () => ok(window.jsQR); s.onerror = no;
    document.head.appendChild(s);
  }));
  const qrFail = t => { qrBox.hidden = false; hint.querySelector('span').textContent = t; hint.classList.add('bad'); };
  // зургийг унших: <img> + onload (хамгийн өргөн дэмжигддэг) → эс бөгөөс createImageBitmap; 6 сек хязгаар
  const withTimeout = (p, ms) => Promise.race([p, new Promise((_, no) => setTimeout(() => no(new Error('timeout')), ms))]);
  const loadImage = async f => {
    const url = URL.createObjectURL(f);
    try {
      return await withTimeout(new Promise((ok, no) => {
        const im = new Image();
        im.onload = () => ok(im); im.onerror = () => no(new Error('img'));
        im.src = url;
      }), 6000);
    } catch (e) {
      URL.revokeObjectURL(url);
      return await withTimeout(createImageBitmap(f), 6000);
    }
  };
  const decodeQR = async f => {
    qrBox.hidden = false; hint.classList.remove('bad'); hint.querySelector('span').textContent = 'QR уншиж байна…';
    try {
      const img = await loadImage(f);
      const W = img.width || img.naturalWidth, H = img.height || img.naturalHeight;
      let text = '';
      if ('BarcodeDetector' in window) {
        try { const r = await withTimeout(new BarcodeDetector({ formats: ['qr_code'] }).detect(img), 4000); text = r[0]?.rawValue || ''; } catch (e) {}
      }
      if (!text) {
        const fn = await loadJsQR();
        // дэлгэцийн зураг дээрх жижиг QR-ийг алдахгүйн тулд хэд хэдэн хэмжээгээр оролдоно
        for (const max of [1200, 2000, 3000]) {
          const k = Math.min(1, max / Math.max(W, H));
          const c = document.createElement('canvas'); c.width = Math.round(W * k); c.height = Math.round(H * k);
          const x = c.getContext('2d', { willReadFrequently: true }); x.drawImage(img, 0, 0, c.width, c.height);
          text = fn(x.getImageData(0, 0, c.width, c.height).data, c.width, c.height, { inversionAttempts: 'attemptBoth' })?.data || '';
          if (text || k === 1) break;
        }
      }
      if (!text) return qrFail('Зурган дээр QR код олдсонгүй. QR жижиг бол томруулж (zoom) байгаад дахин дэлгэцийн зураг авна уу.');
      kindIn.value = 'qr'; inp.disabled = false; msg.disabled = true; inp.value = text;
      // requestSubmit нь iOS 16-аас өмнө байхгүй
      if (scForm.requestSubmit) scForm.requestSubmit();
      else if (scForm.dispatchEvent(new Event('submit', { cancelable: true }))) HTMLFormElement.prototype.submit.call(scForm);
    } catch (e) { qrFail('Зургийг уншиж чадсангүй. Өөр зураг сонгоно уу.'); }
  };
  // «Зургаас сонгох» (Photos) ба «Камер» — хоёулаа ижил уншигч руу
  // Сонгох цонхыг <label for> өөрөө нээнэ (JS .click()-ийг iPhone, апп доторх хөтөч хориглодог)
  $$('#scqr, #scqrcam').forEach(el => el.addEventListener('change', async () => {
    const f = el.files && el.files[0];
    if (!f) return;
    try { await decodeQR(f); } finally { el.value = ''; }
  }));
}

/* оноон хэмжүүрийн хөдөлгөөн */
$$('.sg-val[data-score]').forEach(p => {
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  const v = Math.max(0.5, +p.dataset.score);
  p.style.transition = 'none'; p.style.strokeDasharray = '0.5 100';
  requestAnimationFrame(() => requestAnimationFrame(() => { p.style.transition = ''; p.style.strokeDasharray = v + ' 100'; }));
});

/* харилцах цонх (bottom sheet) */
document.addEventListener('click', e => {
  const o = e.target.closest('[data-open]');
  if (o) { const d = document.getElementById(o.dataset.open); if (d?.showModal) d.showModal(); else d?.setAttribute('open', ''); return; }
  const c = e.target.closest('[data-close]');
  if (c) { c.closest('dialog')?.close(); return; }
  if (e.target.matches('dialog.sheet')) e.target.close();
});

/* хуваалцах */
$$('[data-share]').forEach(b => b.addEventListener('click', async () => {
  const text = b.dataset.share, lab = b.querySelector('span');
  if (navigator.share) { try { await navigator.share({ title: 'Тэнцвэр — залилан шалгах', text }); } catch (e) {} return; }
  try { await navigator.clipboard.writeText(text); if (lab) { const o = lab.textContent; lab.textContent = 'Хуулсан ✓'; setTimeout(() => { lab.textContent = o; }, 2000); } }
  catch (e) { prompt('Хуулаад хуваалцана уу:', text); }
}));

/* хуулсан зүйлээ буулгах (хөтөч зөвшөөрвөл л товч харагдана) */
$$('[data-paste]').forEach(b => {
  if (!navigator.clipboard?.readText) return;
  b.hidden = false;
  b.addEventListener('click', async () => {
    try {
      const t = (await navigator.clipboard.readText()).trim();
      if (!t) return;
      const long = t.length > 60 || /\s\S+\s/.test(t);
      const msg = $('#scmsg'), inp = $('#scq'), kindIn = $('#sckind'), field = $('#scfield');
      if (long && msg) {
        kindIn.value = 'message'; field.classList.add('is-msg'); inp.disabled = true; msg.disabled = false; msg.value = t; msg.focus();
      } else if (inp) { inp.value = t; inp.focus(); }
    } catch (e) { /* зөвшөөрөл өгөөгүй — гараар буулгана */ }
  });
});

/* AI тайлбар */
$$('[data-explain]').forEach(b => b.addEventListener('click', async () => {
  const box = b.closest('#scai'), out = box.querySelector('.sc-ai-out');
  const csrf = document.querySelector('meta[name=csrf]')?.content || '';
  b.disabled = true; out.hidden = false; out.classList.remove('err'); out.textContent = 'Тайлбарлаж байна…';
  try {
    const r = await fetch(box.dataset.url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF': csrf },
      body: JSON.stringify({ kind: box.dataset.kind, q: box.dataset.q }) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok || !d.text) throw new Error(d.error || 'AI одоогоор хариулж чадсангүй.');
    out.textContent = d.text;
    const n = document.createElement('small'); n.className = 'note';
    n.textContent = 'AI тайлбар алдаатай байж болно. Дээрх дүгнэлт, алхмуудыг баримтлаарай.';
    out.appendChild(n); b.hidden = true;
  } catch (e) { out.classList.add('err'); out.textContent = e.message; b.disabled = false; }
}));
}
