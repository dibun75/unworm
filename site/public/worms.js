// Draws the worms and moves them past the scan line. Without JavaScript, the list can still be scrolled.
const band = document.querySelector(".scan");
const reel = band.querySelector(".reel");
const list = reel.querySelector("ul");
const originals = [...list.children];
const still = matchMedia("(prefers-reduced-motion: reduce)");
const TURN = Math.PI * 2;

/* Each shape calls dot(x, y, z) with numbers from about -1 to 1. */
// A tube around a curve, with rings like a worm's body.
function tube(dot, curve, radius, rings, sides, drift) {
  for (let i = 0; i <= rings; i++) {
    const u = i / rings;
    const [x, y] = curve(u);
    const [x2, y2] = curve(u + 0.01);
    const len = Math.hypot(x2 - x, y2 - y) || 1;
    const nx = -(y2 - y) / len, ny = (x2 - x) / len;
    const r = radius(u) * (i % 4 ? 1 : 1.13);
    for (let j = 0; j < sides; j++) {
      const a = (j / sides) * TURN;
      const c = Math.cos(a) * r, s = Math.sin(a) * r;
      const [dx, dy] = drift ? drift(u, i * 31 + j * 17) : [0, 0];
      // The small lean on s shows the rings as ovals instead of flat lines.
      dot(x + nx * c + (ny * s) / 3 + dx, y + ny * c - (nx * s) / 3 + dy, s / radius(0.5));
    }
  }
}
const shapes = {
  // A giant sandworm, mouth open.
  hulud(dot, t) {
    const sway = Math.sin(t * 0.7) * 0.07;
    const curve = (u) => [-1.15 + u * 1.5 + sway * u, 0.95 - Math.sin(u * 2.35) * 1.05 + u * 0.1];
    tube(dot, curve, (u) => 0.3 + u * 0.1, 74, 40);
    const [x, y] = curve(1);
    const [bx, by] = curve(0.99);
    const len = Math.hypot(x - bx, y - by);
    const tx = (x - bx) / len, ty = (y - by) / len;
    const open = 0.44 + Math.sin(t * 1.4) * 0.05;
    for (let k = 0; k < 30; k++) {
      const a = (k / 30) * TURN + t * 0.12;
      for (let d = 0; d < 11; d++) {
        const r = open * (1 - d * 0.075), out = 0.16 - d * 0.004;
        const c = Math.cos(a) * r, s = Math.sin(a) * r;
        dot(x + tx * out - ty * c + (tx * s) / 2.2, y + ty * out + tx * c + (ty * s) / 2.2, 1 - d * 0.1);
      }
    }
  },
  // Several small, quick ones.
  mini(dot, t) {
    for (let k = 0; k < 4; k++) {
      const way = k % 2 ? -1 : 1;
      const curve = (u) => [
        way * (u * 1.25 - 0.6) + (k - 1.5) * 0.16 + Math.sin(t * 0.5 + k) * 0.08,
        -0.66 + k * 0.44 + Math.sin(u * 7 - t * 2.4 + k * 2) * 0.13,
      ];
      tube(dot, curve, (u) => 0.1 * Math.sqrt(Math.sin(Math.PI * Math.min(0.96, 0.08 + u * 0.88))), 42, 16);
    }
  },
  // Its body turns into mist.
  miasma(dot, t) {
    const curve = (u) => [0.95 - u * 1.9, Math.sin(u * 5 + t * 0.6) * 0.36];
    const drift = (u, seed) => {
      const loose = Math.max(0, u - 0.3) ** 1.7;
      return [
        Math.sin(seed * 12.9 + t * 0.5) * loose * 0.75,
        Math.cos(seed * 7.7 + t * 0.4) * loose * 1.15,
      ];
    };
    tube(dot, curve, (u) => 0.27 - u * 0.08, 84, 32, drift);
  },
  // Links of a hanging chain.
  chain(dot, t) {
    for (let k = 0; k < 7; k++) {
      const y0 = -0.95 + k * 0.32;
      const x0 = Math.sin(t * 0.9 - k * 0.35) * 0.05 * k;
      const turn = (k % 2 ? 1.15 : 0.2) + Math.sin(t * 0.6 + k) * 0.15;
      for (let i = 0; i < 64; i++) {
        const a = (i / 64) * TURN;
        for (let j = 0; j < 7; j++) {
          const b = (j / 7) * TURN, r = 0.055 * Math.cos(b);
          const x = Math.cos(a) * (0.19 + r), z = Math.sin(b) * 0.055;
          dot(x0 + x * Math.cos(turn) + z * Math.sin(turn), y0 + Math.sin(a) * (0.26 + r), z * 8 - x * Math.sin(turn) * 4);
        }
      }
    }
  },
  // A blanket with something crawling under it.
  blanket(dot, t) {
    const at = Math.sin(t * 0.45) * 0.6;
    for (let i = 0; i <= 62; i++) {
      for (let j = 0; j <= 30; j++) {
        const x = (i / 62) * 2 - 1, d = (j / 30) * 2 - 1;
        const wave = Math.sin(x * 5 + t * 0.8 + d * 2) * 0.05 + Math.sin(d * 6 - t * 0.5) * 0.03;
        const crawl = [0, 1, 2].reduce((sum, k) => {
          const dx = x - at + k * 0.26, dy = d - Math.sin(t * 1.3 - k) * 0.12;
          return sum + (0.42 - k * 0.08) * Math.exp(-(dx * dx * 40 + dy * dy * 14));
        }, 0);
        dot(x * (1 + d * 0.14), d * 0.5 + 0.2 - wave - crawl, wave * 6 + crawl * 2.4);
      }
    }
  },
  // A worm between the curly braces of a settings file.
  braces(dot, t) {
    for (const side of [-1, 1]) {
      const brace = (u) => {
        const v = u * 2 - 1, a = Math.abs(v);
        const hook = 0.2 * Math.max(0, (a - 0.82) / 0.18) ** 2;
        const point = 0.2 * Math.max(0, 1 - a / 0.2) ** 2;
        return [side * (0.82 - hook + point), v * 0.85];
      };
      tube(dot, brace, () => 0.055, 70, 12);
    }
    const curve = (u) => [-0.52 + u * 1.04, Math.sin(u * 8 - t * 1.8) * (0.3 - u * 0.1)];
    tube(dot, curve, (u) => 0.13 * Math.sqrt(Math.sin(Math.PI * Math.min(0.94, 0.08 + u * 0.88))), 60, 24);
  },
};

// Copies fill the loop. Only the first set is read aloud.
let cards = [], setWidth = 0, beam = 0, reelLeft = 0;
for (const card of originals) card.prepend(document.createElement("canvas"));
function layout() {
  for (const copy of list.querySelectorAll("[aria-hidden]")) copy.remove();
  const gap = parseFloat(getComputedStyle(list).columnGap);
  setWidth = originals.reduce((sum, card) => sum + card.offsetWidth + gap, 0);
  const extra = still.matches ? 0 : Math.ceil(reel.clientWidth / setWidth) + 1;
  for (let n = 0; n < extra; n++)
    for (const card of originals) {
      const copy = card.cloneNode(true);
      copy.setAttribute("aria-hidden", "true");
      list.append(copy);
    }
  const box = reel.getBoundingClientRect();
  beam = innerWidth / 2;
  reelLeft = box.left;
  const scale = Math.min(devicePixelRatio || 1, 2);
  cards = [...list.children].map((el) => {
    const canvas = el.querySelector("canvas");
    const w = canvas.clientWidth, h = canvas.clientHeight;
    canvas.width = w * scale;
    canvas.height = h * scale;
    const ctx = canvas.getContext("2d");
    ctx.scale(scale, scale);
    return { el, ctx, w, h, left: el.offsetLeft, shape: shapes[el.dataset.shape] };
  });
}

const depths = (color) => [0, 1, 2, 3].map((n) => ({ color, alpha: 0.35 + n * 0.21, dot: 1.2 + n * 0.4, dots: [] }));
const groups = [...depths("#f291a4"), ...depths("#8fb9e6"), { color: "#ffffff", alpha: 1, dot: 2.8, dots: [] }];
function draw(t) {
  for (const { el, ctx, w, h, left, shape } of cards) {
    const x0 = reelLeft + left - reel.scrollLeft;
    if (x0 > innerWidth || x0 + w < 0) continue;
    const line = beam - x0;
    el.classList.toggle("seen", line > w / 2);
    ctx.clearRect(0, 0, w, h);
    const size = Math.min(w / 2.35, h / 2.15);
    // Dots are grouped by color and depth, because changing color for each one is slow.
    for (const group of groups) group.dots.length = 0;
    shape((x, y, z) => {
      const px = w / 2 + x * size, py = h / 2 + y * size;
      const near = Math.max(0, Math.min(3, Math.floor((z + 1) * 2)));
      const lit = Math.abs(px - line) < 14;
      groups[lit ? 8 : near + (px < line ? 0 : 4)].dots.push(px, py);
    }, t);
    for (const { color, alpha, dot, dots } of groups) {
      ctx.globalAlpha = alpha;
      ctx.fillStyle = color;
      for (let i = 0; i < dots.length; i += 2) ctx.fillRect(dots[i], dots[i + 1], dot, dot);
    }
  }
}

const button = document.createElement("button");
button.type = "button";
button.textContent = "Pause";
let paused = false, held = false, visible = false, frame = 0, last = 0, clock = 0, at = 0, resume = 0;
button.addEventListener("click", () => {
  paused = !paused;
  button.textContent = paused ? "Play" : "Pause";
  start();
});

function tick(now) {
  frame = 0;
  const step = Math.min(0.05, (now - last) / 1000);
  last = now;
  if (!paused) clock += step;
  // Someone who swipes or scrolls the reel has control of it for a moment.
  if (Math.abs(reel.scrollLeft - at) > 2) {
    at = reel.scrollLeft;
    resume = now + 1500;
  } else if (!paused && !held && now > resume) {
    at += step * 46;
    if (at >= setWidth) at -= setWidth;
    reel.scrollLeft = at;
  }
  draw(clock);
  start();
}
function start() {
  if (visible && !still.matches && !frame) {
    frame = requestAnimationFrame((now) => {
      last = last && now - last < 100 ? last : now;
      tick(now);
    });
  }
}

const hold = (on) => () => (held = on);
reel.addEventListener("pointerenter", (e) => e.pointerType === "mouse" && (held = true));
reel.addEventListener("pointerleave", hold(false));
reel.addEventListener("touchstart", hold(true), { passive: true });
reel.addEventListener("touchend", hold(false));
reel.addEventListener("touchcancel", hold(false));
reel.addEventListener("focus", hold(true));
reel.addEventListener("blur", hold(false));
reel.addEventListener("scroll", () => still.matches && draw(2), { passive: true });

function setup() {
  layout();
  button.hidden = still.matches;
  draw(still.matches ? 2 : clock);
  start();
}
band.querySelector(".scan-head").append(button);
let width = innerWidth;
addEventListener("resize", () => {
  // Phones report a resize when the address bar hides. Only the width matters here.
  if (innerWidth === width) return;
  width = innerWidth;
  setup();
});
still.addEventListener("change", setup);
new IntersectionObserver(([entry]) => {
  visible = entry.isIntersecting;
  start();
}).observe(band);
setup();
document.fonts.ready.then(setup);
