if (['/osd-pages-writer-rehearsal/', '/osd-pages-writer-rehearsal/index.html'].includes(window.location.pathname)) {
  const trigger = document.querySelector('#fixture-trigger');
  const output = document.querySelector('#fixture-count');
  let count = 0;
  trigger.addEventListener('click', () => {
    count += 1;
    output.value = String(count);
  });
  trigger.disabled = false;
}
