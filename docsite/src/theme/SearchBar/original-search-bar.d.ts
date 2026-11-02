// @easyops-cn/docusaurus-search-local ships no types for this deep client path.
declare module "@easyops-cn/docusaurus-search-local/dist/client/client/theme/SearchBar" {
  import type { ComponentType } from "react";
  const SearchBar: ComponentType<Record<string, unknown>>;
  export default SearchBar;
}
