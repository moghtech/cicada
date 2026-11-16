/**
 * Whether the page would have the browser ask before unloading: a
 * `beforeunload` it cancels ([useLeaveGuard]).
 */
export function unloadPrevented(): boolean {
  const event = new Event("beforeunload", { cancelable: true });
  window.dispatchEvent(event);
  return event.defaultPrevented;
}
