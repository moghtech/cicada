/** Where Core is: the dev server's `VITE_CICADA_HOST`, else this
 * page's origin (Core serves the app). A leaf module, so any layer
 * can import it without loading the app entry. */
export const CICADA_BASE_URL =
  import.meta.env.VITE_CICADA_HOST || location.origin;
