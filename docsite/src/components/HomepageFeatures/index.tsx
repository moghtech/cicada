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
    title: "Scoped Secrets",
    icon: KeyRound,
    to: "/docs/secrets",
    description: (
      <>
        Store secrets in a tree of environments like app, app/dev, and
        app/prod, where each child inherits its parents. Rotate a value once to
        update every device on its next sync. Vault-compatible API for existing
        integrations.
      </>
    ),
  },
  {
    title: "Central Filesystems",
    icon: FolderTree,
    to: "/docs/filesystems",
    description: (
      <>
        Define trees of config files once, centrally, and mount them on any
        number of devices. Easily distribute full configuration files, certificates,
        ssh keys and other sensitive files required by your applications.
      </>
    ),
  },
  {
    title: "Secret Interpolation",
    icon: Braces,
    to: "/docs/templates",
    description: (
      <>
        Reference secrets inline from any config file, and layer one or more
        environments to provide secrets. Templates stay identical across environments
        and secrets stay out of your files.
      </>
    ),
  },
  {
    title: "In-Memory Delivery",
    icon: MemoryStick,
    to: "/docs/mounts",
    description: (
      <>
        Files and Secrets are delivered to applications directly via API or RAM-backed tmpfs mounts.
        Secrets never touch disk, and bind mounts carry them straight into containers for
        broad compatibility with existing applications.
      </>
    ),
  },
  {
    title: "Central Access Control",
    icon: Shield,
    to: "/docs/access-control",
    description: (
      <>
        Groups of users and devices read the filesystem and secret
        environment of their own name, and policies grant them any others,
        read-only or read-write. Disable a device to cut its access instantly.
      </>
    ),
  },
  {
    title: "Manage Encryption",
    icon: Lock,
    to: "/docs/encryption",
    description: (
      <>
        Complete suite to manage secret and file encryption, including
        XChaCha20-Poly1305 and AES-256-GCM, rotation utilities, and remote
        initialization through external providers.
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
        for known-good states. Deletes archive first instead of destroy.
      </>
    ),
  },
  {
    title: "Unlimited Devices",
    icon: Server,
    to: "/docs/setup/connect-devices",
    description: (
      <>
        A small stateless agent mounts your secrets and filesystems on each machine.
        Onboarding keys let whole fleets self-register and immediately gain
        intended access with group initialization.
      </>
    ),
  },
  {
    title: "API and Client Libraries",
    icon: Code,
    to: "/docs/ecosystem/api",
    description: (
      <>
        Full OpenAPI spec, libraries to make your applications act as Cicada Devices,
        typesafe Rust and TypeScript clients, and a Terraform provider to manage
        your configuration as code.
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
