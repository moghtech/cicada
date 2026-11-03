import clsx from "clsx";
import Link from "@docusaurus/Link";
import useDocusaurusContext from "@docusaurus/useDocusaurusContext";
import Layout from "@theme/Layout";
import HomepageFeatures from "@site/src/components/HomepageFeatures";
import styles from "./index.module.css";
import { JSX } from "react";

function HomepageHeader() {
  const { siteConfig } = useDocusaurusContext();
  return (
    <header className={clsx("hero hero--primary", styles.heroBanner)}>
      <div className="container">
        <div
          style={{
            display: "flex",
            gap: "1.5rem",
            justifyContent: "center",
            alignItems: "center",
          }}
        >
          <img
            style={{ width: "96px", height: "auto" }}
            src="img/mogh-512x512.png"
            alt="Cicada"
          />
          <h1
            className="hero__title"
            style={{
              margin: 0,
              fontWeight: 600,
              letterSpacing: "0.1rem",
            }}
          >
            Cicada
          </h1>
        </div>
        <p className="hero__subtitle" style={{ marginTop: "1.5rem" }}>
          {siteConfig.tagline}
        </p>
        <div className={styles.buttons}>
          <Link
            className={
              "button button--secondary button--lg " +
              styles["mobile-full-grid"]
            }
            to="/docs/intro"
          >
            Docs
          </Link>
          <Link
            className={
              "button button--secondary button--lg " +
              styles["mobile-full-grid"]
            }
            to="https://github.com/moghtech/cicada"
          >
            GitHub
          </Link>
        </div>
      </div>
    </header>
  );
}

export default function Home(): JSX.Element {
  const { siteConfig } = useDocusaurusContext();
  return (
    <Layout title="Home" description={siteConfig.tagline}>
      <HomepageHeader />
      <main>
        <HomepageFeatures />
      </main>
    </Layout>
  );
}
