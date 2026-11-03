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
        <div style={{ display: "flex", gap: "1rem", justifyContent: "center" }}>
          <div style={{ position: "relative", marginTop: "2rem" }}>
            <img
              style={{
                width: "600px",
                height: "auto",
                mixBlendMode: "multiply",
                opacity: 0.85
              }}
              src="img/cicada-silhouette.svg"
              alt="cicada-silhouette"
            />
            <h1
              className="hero__title"
              style={{
                margin: 0,
                position: "absolute",
                top: "37%",
                left: "50%",
                transform: "translate(-50%, -50%)",
                color: "white",
                fontWeight: 600,
                letterSpacing: "0.1rem",
              }}
            >
              Cicada
            </h1>
          </div>
        </div>
        <p className="hero__subtitle" style={{ marginTop: "1rem" }}>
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
