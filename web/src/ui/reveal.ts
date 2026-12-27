/** Brings a form that just opened into view: below the edge, the button that opened it seems to do nothing. */
export function reveal(element: HTMLElement | null): void {
  element?.scrollIntoView?.({ block: 'nearest', behavior: 'smooth' });
}

/**
 * A ref for what took a form's place: the button that had focus is gone, so focus goes to the step,
 * which is then read out, and the keyboard goes on from there. The element takes `tabIndex={-1}`,
 * or holds the step's first field.
 */
export function focusStep(element: HTMLElement | null): void {
  (element?.querySelector('input') ?? element)?.focus({ preventScroll: true });
}
