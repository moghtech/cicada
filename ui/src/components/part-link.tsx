import ResourceLink from "@/components/resource-link";
import type { SplitKeyPart } from "@/lib/hooks";

/** A link to a Split key's part: its state from the listing, else its
 * name alone (a key the client does not list, so never read by id). */
export default function PartLink({ part }: { part: SplitKeyPart }) {
  return (
    <ResourceLink
      type="EncryptionKey"
      id={part.id}
      resource={part.listed ?? { name: part.name }}
      intention={part.listed ? undefined : "None"}
    />
  );
}
