import clsx from "clsx";
import Heading from "@theme/Heading";
import Link from "@docusaurus/Link";
import styles from "./styles.module.css";
import { JSX } from "react";
import {
  type LucideIcon,
  FolderTree,
  KeyRound,
  Braces,
  MemoryStick,
  Shield,
  Lock,
  History,
  Server,
  Code,
} from "lucide-react";

type FeatureItem = {
  title: string;
  icon: LucideIcon;
  description: JSX.Element;
  to: string;
};

const FeatureList: FeatureItem[] = [
  {
    title: "Central Filesystems",
    icon: FolderTree,
    to: "/docs/filesystems",
    description: (
      <>
        Define trees of config files once, centrally, and mount them on any
        number of devices. No repos to clone, no files to copy around.
      </>
    ),
  },
  {
    title: "Scoped Secrets",
    icon: KeyRound,
    to: "/docs/secrets",
    description: (
      <>
        Store secrets in environments like base, dev, and prod. Layer
        environments per deployment, and rotate a value once to update every
        device on its next sync.
      </>
    ),
  },
  {
    title: "Secret Templates",
    icon: Braces,
    to: "/docs/templates",
    description: (
      <>
        Reference secrets inline from any config file. Values are resolved at
        delivery time, so templates stay identical across environments and
        secrets stay out of your files.
      </>
    ),
  },
  {
    title: "In-Memory Delivery",
    icon: MemoryStick,
    to: "/docs/mounts",
    description: (
      <>
        Files are delivered to RAM-backed tmpfs mounts, or served live over
        FUSE. Secrets never touch disk, and bind mounts carry them straight
        into containers.
      </>
    ),
  },
  {
    title: "Central Access Control",
    icon: Shield,
    to: "/docs/access-control",
    description: (
      <>
        Policies grant groups of users and devices access to specific
        filesystems and secret environments, read-only or read-write.
        Disable a device to cut its access instantly.
      </>
    ),
  },
  {
    title: "Encrypted at Rest",
    icon: Lock,
    to: "/docs/encryption",
    description: (
      <>
        Envelope encryption with named keys. Memory keys are never persisted,
        so database access alone yields only ciphertext.
      </>
    ),
  },
  {
    title: "Checkpoints",
    icon: History,
    to: "/docs/checkpoints",
    description: (
      <>
        Automatic version history on files and secrets, with named checkpoints
        for known-good states. Deletes archive instead of destroy.
      </>
    ),
  },
  {
    title: "Unlimited Devices",
    icon: Server,
    to: "/docs/setup/connect-devices",
    description: (
      <>
        A small stateless agent mounts your filesystems on each machine.
        Onboarding keys let whole fleets self-register with the right groups.
      </>
    ),
  },
  {
    title: "API and Client Libraries",
    icon: Code,
    to: "/docs/ecosystem/api",
    description: (
      <>
        Full OpenAPI spec served by Core itself, typesafe Rust and TypeScript
        clients, and a Terraform provider to manage everything as code.
      </>
    ),
  },
];

function Feature({ title, icon: Icon, description, to }: FeatureItem) {
  return (
    <div className={clsx("col col--4", styles.featureCol)}>
      <Link to={to} className={styles.featureCardLink}>
        <div className={styles.featureCard}>
          <div className={styles.featureHeader}>
            <Heading as="h3">{title}</Heading>
            <Icon className={styles.featureIcon} />
          </div>
          <p>{description}</p>
        </div>
      </Link>
    </div>
  );
}

export default function HomepageFeatures(): JSX.Element {
  return (
    <section className={styles.features}>
      <div className="container">
        <div className="row">
          {FeatureList.map((props, idx) => (
            <Feature key={idx} {...props} />
          ))}
        </div>
      </div>
    </section>
  );
}
