// Top-layer <dialog> animation & closedby fallback helpers
// Follows modern-web-guidance: dialog & animate-to-from-top-layer

let supportsDisplayTransition;

function canTransitionDisplay() {
  if (supportsDisplayTransition !== undefined) return supportsDisplayTransition;
  if (!window.CSS?.supports?.('transition-behavior', 'allow-discrete') || !document.body) {
    return false;
  }
  const probe = document.createElement('div');
  probe.style.cssText = 'transition: display 1s allow-discrete !important; display: block;';
  document.body.appendChild(probe);
  getComputedStyle(probe).display;
  probe.style.display = 'none';
  supportsDisplayTransition = getComputedStyle(probe).display === 'block';
  probe.remove();
  return supportsDisplayTransition;
}

function supportsTopLayerExit() {
  return Boolean(window.CSS?.supports?.('overlay', 'auto') && canTransitionDisplay());
}

export async function closeDialogSmooth(dialogEl) {
  if (!dialogEl || !dialogEl.open) return;
  if (!supportsTopLayerExit()) {
    dialogEl.setAttribute('data-closing', '');
    const animations = dialogEl.getAnimations ? dialogEl.getAnimations({ subtree: true }) : [];
    if (animations.length > 0) {
      await Promise.race([
        Promise.allSettled(animations.map((a) => a.finished)),
        new Promise((r) => setTimeout(r, 450)),
      ]);
    }
    if (!dialogEl.hasAttribute('data-closing')) return;
    dialogEl.removeAttribute('data-closing');
  }
  dialogEl.close();
}

// Fallback light-dismiss when native closedby="any" is unavailable (e.g. Safari)
export function attachDialogLightDismiss(dialogEl) {
  if (!dialogEl) return () => {};
  const onCancel = (ev) => {
    ev.preventDefault();
    closeDialogSmooth(dialogEl);
  };
  dialogEl.addEventListener('cancel', onCancel);

  let cleanupPointer = () => {};
  if (!('closedBy' in HTMLDialogElement.prototype)) {
    const isOutside = (ev) => {
      const r = dialogEl.getBoundingClientRect();
      return ev.clientX < r.left || ev.clientX > r.right || ev.clientY < r.top || ev.clientY > r.bottom;
    };
    let pressedOutside = false;
    const onDown = (ev) => {
      pressedOutside = isOutside(ev);
    };
    const onUp = (ev) => {
      if (pressedOutside && isOutside(ev)) {
        closeDialogSmooth(dialogEl);
      }
      pressedOutside = false;
    };
    dialogEl.addEventListener('pointerdown', onDown);
    dialogEl.addEventListener('pointerup', onUp);
    cleanupPointer = () => {
      dialogEl.removeEventListener('pointerdown', onDown);
      dialogEl.removeEventListener('pointerup', onUp);
    };
  }

  return () => {
    dialogEl.removeEventListener('cancel', onCancel);
    cleanupPointer();
  };
}
