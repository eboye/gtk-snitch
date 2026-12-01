const trailer = document.querySelector('#trailer-video');
const playButton = document.querySelector('.play');
playButton.hidden = false;

playButton.addEventListener('click', async () => {
  try {
    await trailer.play();
  } catch {
    playButton.hidden = true;
    trailer.focus();
  }
});

trailer.addEventListener('play', () => {
  const moveFocus = document.activeElement === playButton;
  playButton.hidden = true;
  if (moveFocus) trailer.focus();
}, { once: true });

const copyButton = document.querySelector('.copy');
const copyStatus = document.querySelector('.copy-status');

if (navigator.clipboard?.writeText) {
  copyButton.hidden = false;
  copyButton.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(document.querySelector('#demo-command').textContent);
      copyStatus.textContent = 'Commands copied.';
    } catch {
      copyStatus.textContent = 'Select the commands to copy them manually.';
    }
  });
}
