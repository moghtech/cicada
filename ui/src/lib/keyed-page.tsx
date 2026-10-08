import type { ComponentType } from "react";
import { useParams } from "react-router-dom";

/**
 * `Page`, remounted whenever the route param `param` (the entity
 * id) changes. A route renders the same element for every entity of
 * its type, so React keeps a mounted page, and all of its state,
 * when a link, the omni search, a breadcrumb or back / forward moves
 * on to another entity: an unsaved config draft (a typed credential
 * included), a picked move target, a table's page and row selection
 * would carry over and apply to the next one. Keyed by the id, each
 * entity starts from its own record.
 */
export function keyedByParam(param: string, Page: ComponentType) {
  return function KeyedPage() {
    const id = useParams()[param];
    return <Page key={id} />;
  };
}
