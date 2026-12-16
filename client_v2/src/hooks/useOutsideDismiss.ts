import { createEffect, onCleanup } from 'solid-js';

/**
 * Calls `dismiss` when a `pointerdown` fires outside every one of the
 * elements that `refs` return (the "safe zone").  Only activates when
 * `isActive()` is true.
 *
 * The refs are read when the event fires, not when the hook is called,
 * because Solid assigns element refs after the component body runs.  Passing
 * the elements themselves would capture `undefined` and make every tap,
 * including one inside the safe zone, count as outside.
 *
 * Uses capture phase so it can intercept the event before
 * `stopPropagation` calls from descendants.
 */
export function useOutsideDismiss(
    isActive: () => boolean,
    dismiss: () => void,
    ...refs: Array<() => HTMLElement | undefined>
) {
    createEffect(() => {
        if (!isActive()) return;

        const onPointerDown = (e: PointerEvent) => {
            const target = e.target as Element;
            if (refs.some((ref) => ref()?.contains(target))) return;
            dismiss();
        };

        document.addEventListener('pointerdown', onPointerDown, true);
        onCleanup(() => document.removeEventListener('pointerdown', onPointerDown, true));
    });
}
