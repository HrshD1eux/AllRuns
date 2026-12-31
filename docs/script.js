// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me> | SPDX-License-Identifier: GPL-3.0-only

(function () {
  const mainImg = document.getElementById("active-shot-img");
  const mainCaption = document.getElementById("active-shot-caption");
  const heroImg = document.getElementById("hero-shot-img");
  const tabButtons = document.querySelectorAll("[data-shot-src]");

  if (mainImg && tabButtons.length > 0) {
    tabButtons.forEach((btn) => {
      btn.addEventListener("click", () => {
        const src = btn.getAttribute("data-shot-src");
        const caption = btn.getAttribute("data-shot-caption") || "";
        const alt = btn.getAttribute("data-shot-alt") || "AllRuns Screenshot";
        if (src) {
          mainImg.src = src;
          mainImg.alt = alt;
        }
        if (mainCaption) {
          mainCaption.textContent = caption;
        }
        tabButtons.forEach((b) => {
          b.classList.toggle("active", b.getAttribute("data-shot-src") === src);
        });
      });
    });
  }

  const lightbox = document.getElementById("shot-lightbox");
  const lightboxImg = document.getElementById("lightbox-img");
  const lightboxTitle = document.getElementById("lightbox-title");
  const lightboxClose = document.getElementById("lightbox-close");

  function openLightbox(src, alt, titleText) {
    if (!lightbox || !lightboxImg) return;
    lightboxImg.src = src;
    lightboxImg.alt = alt;
    if (lightboxTitle) lightboxTitle.textContent = titleText || alt;
    lightbox.classList.add("open");
  }

  if (mainImg) {
    mainImg.addEventListener("click", () => {
      openLightbox(
        mainImg.src,
        mainImg.alt,
        mainCaption ? mainCaption.textContent : mainImg.alt
      );
    });
  }

  if (heroImg) {
    heroImg.addEventListener("click", () => {
      openLightbox(heroImg.src, heroImg.alt, heroImg.alt);
    });
  }

  if (lightbox) {
    lightbox.addEventListener("click", (e) => {
      if (e.target === lightbox || e.target === lightboxClose) {
        lightbox.classList.remove("open");
      }
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        lightbox.classList.remove("open");
      }
    });
  }

  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const el = targetId ? document.getElementById(targetId) : null;
      if (!el) return;
      const original = btn.textContent;
      try {
        await navigator.clipboard.writeText(el.textContent || "");
        btn.textContent = "Copied";
      } catch {
        btn.textContent = "Select & Ctrl+C";
      }
      setTimeout(() => {
        btn.textContent = original;
      }, 1500);
    });
  });
})();
