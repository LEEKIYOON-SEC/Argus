try {
  const t = localStorage.getItem('argus-theme'); if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
  if (localStorage.getItem('argus-nav') === 'rail') document.documentElement.dataset.nav = 'rail';
} catch (e) {}