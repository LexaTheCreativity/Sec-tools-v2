// Falling "matrix" code behind every page. Opacity is set in style.css (#matrix).
const canvas = document.getElementById("matrix");
const ctx = canvas.getContext("2d");
const COLOR = "#7dd3fc";
const SIZE = 16;        // character size in pixels
const FRAME_MS = 60;    // higher = slower
const CHARS = "アイウエオカキクケコサシスセソタチツテトナニヌネノ0123456789ABCDEF<>/{}$#";

const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
let drops = [];
let last = 0;

function step() {
  // A see-through black layer each frame makes older characters fade out.
  ctx.fillStyle = "rgb(0 0 0 / .08)";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = COLOR;
  drops.forEach((row, column) => {
    const char = CHARS[Math.floor(Math.random() * CHARS.length)];
    ctx.fillText(char, column * SIZE, row * SIZE);
    const finished = row * SIZE > canvas.height && Math.random() > 0.97;
    drops[column] = finished ? 0 : row + 1;
  });
}

function reset() {
  canvas.width = window.innerWidth;
  canvas.height = window.innerHeight;
  ctx.font = `${SIZE}px monospace`;
  const rows = Math.ceil(canvas.height / SIZE);
  drops = Array.from({ length: Math.ceil(canvas.width / SIZE) }, () => Math.floor(Math.random() * rows));
  // Start with the screen already filled; also the still picture for reduced motion.
  for (let i = 0; i < 40; i++) step();
}

function animate(now) {
  if (!reducedMotion.matches && now - last >= FRAME_MS) {
    last = now;
    step();
  }
  requestAnimationFrame(animate);
}

window.addEventListener("resize", reset);
reset();
requestAnimationFrame(animate);