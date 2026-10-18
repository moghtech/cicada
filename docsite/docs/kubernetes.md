# Kubernetes

Cicada Core runs anywhere the cluster can reach, and nothing Cicada-specific has to run in the pods that consume secrets. A Periphery Deployment keeps Kubernetes **Secrets and ConfigMaps** current and rolls the workloads reading them, cluster tooling such as **External Secrets Operator** and the **Secrets Store CSI driver** read Cicada through its [Vault API](./ecosystem/vault-api.md), and an application that wants its configuration in memory embeds the [loader](./application-loader.md) or runs Periphery as a sidecar. Every flow authenticates the pod with its own **service account token**, so no Cicada credential is stored in the cluster.

```mermaid
flowchart LR
  Core["Cicada Core"]
  subgraph Cluster
    P["Periphery Deployment"] -->|writes| S["Secret / ConfigMap"]
    S -->|envFrom, volume| App1["app pods"]
    P -.->|rollout restart| App1
    ESO["External Secrets Operator"] -->|writes| S2["Secret"]
    S2 --> App2["app pods"]
    CSI["Secrets Store CSI driver"] -->|mounts files| App3["app pod"]
    Side["Periphery sidecar or loader"] -->|tmpfs files or in memory| App4["app pod"]
  end
  Core <-->|websocket| P
  Core <-->|Vault API| ESO
  Core <-->|Vault API| CSI
  Core <-->|websocket| Side
```

| Flow                                                       | The pod gets                                              | Runs in the cluster                  | Changes arrive                                                            |
| ---------------------------------------------------------- | --------------------------------------------------------- | ------------------------------------ | ------------------------------------------------------------------------- |
| [Periphery writing Secrets](#periphery-writing-secrets-and-configmaps) | Plain Secrets and ConfigMaps, `envFrom` and volumes as usual | One Periphery per namespace or cluster | Pushed within a second, then a `rollout=` hook restarts the readers       |
| [External Secrets Operator](#external-secrets-operator)    | Plain Secrets                                             | The operator                         | On the `refreshInterval` of each ExternalSecret                           |
| [Secrets Store CSI driver](#secrets-store-csi-driver)      | Files in a CSI volume                                     | The driver and the Vault provider    | On the driver's rotation poll                                             |
| [Sidecar or loader](#periphery-as-a-sidecar-and-the-loader) | Files on a tmpfs shared with the app, or values in memory | Periphery next to each app, or nothing | Pushed within a second, a signal, a reload callback or an exit            |

## Trust the cluster

Each flow starts the same way: the cluster becomes a [trusted issuer](./setup/authentication.mdx#trusted-issuers), with one rule per service account that will present a token. A rule names the service account through the token's `sub` claim, and gives the identity its Cicada groups. Most clusters serve their signing keys to authenticated callers only, so they are stored as a static key set.

```bash
kubectl get --raw /.well-known/openid-configuration | jq -r .issuer   # the issuer_url
kubectl get --raw /openid/v1/jwks > cluster-jwks.json                  # the keys
```

```hcl title="main.tf"
resource "cicada_trusted_issuer" "cluster" {
  name        = "Kubernetes"
  issuer_url  = "https://kubernetes.default.svc.cluster.local"
  audiences   = ["https://cicada.example.com"] # the audience the pods request their tokens for
  keys_source = "Static"
  keys        = file("${path.module}/cluster-jwks.json")
  rules = [
    {
      # Periphery pods: the onboarding key below binds to this rule, and its groups apply.
      name   = "Periphery"
      claims = [{ claim = "sub", pattern = "system:serviceaccount:apps:cicada-periphery" }]
    },
    {
      # External Secrets Operator logs in as this user, through the Vault API.
      name           = "External Secrets"
      claims         = [{ claim = "sub", pattern = "system:serviceaccount:apps:external-secrets" }]
      groups         = ["external-secrets"]
      token_ttl_secs = 900
    },
    {
      # Pods mounting a CSI volume log in as this user, one rule per service account.
      name           = "CSI readers"
      claims         = [{ claim = "sub", pattern = "system:serviceaccount:apps:app" }]
      groups         = ["app"]
      token_ttl_secs = 900
    },
  ]
}
```

- The `audiences` entry is what every pod requests its token for: a projected volume's `audience`, the operator's `serviceAccountRef.audiences`, the CSI provider's `audience` parameter. Use Cicada's URL, never the cluster's default audience, which every other service trusting the cluster would accept too.
- `sub` is `system:serviceaccount:<namespace>:<name>`. The namespace and the account name are also available as the nested claims `kubernetes.io.namespace` and `kubernetes.io.serviceaccount.name`, so one rule can match every service account of a namespace (see [rule matching](./setup/authentication.mdx#rule-matching)).
- A rule's `groups` apply to the user that logs in through it. A Periphery device gets the groups of the [onboarding key](#2-the-onboarding-key-and-the-grant) bound to its rule instead.

<details>
<summary>Key rotation, Core inside the cluster, and managing issuers in the UI</summary>

- A static key set has to be updated when the cluster rotates its signing keys (`kubectl get --raw /openid/v1/jwks` again, then apply): tokens signed with a key Core does not know are refused with `400`.
- A Core [running in the cluster](#running-core-in-the-cluster) reaches the API server, so it can leave `keys_source` at its default and follow rotations through discovery, but only where the cluster serves its discovery document and keys to unauthenticated callers (a ClusterRoleBinding of `system:service-account-issuer-discovery` to `system:unauthenticated`), since Core fetches them without a token. The static form works everywhere.
- Super admins can also create the issuer and its rules on the **Login** page, and read the generated rule ids there.

</details>

## Periphery writing Secrets and ConfigMaps

One Periphery Deployment holds the websocket to Core and writes each environment into a Secret and each filesystem folder into a Secret or ConfigMap, through the cluster's API with its own service account. The pods consume them the usual way, and a `rollout=` hook restarts them when the contents change. Nothing of the applications has to know about Cicada.

```mermaid
sequenceDiagram
  participant Core
  participant Periphery as Periphery pod
  participant API as Kubernetes API
  participant App as app pods
  Core-->>Periphery: secret changed (websocket push)
  Periphery->>Core: fetch the environment
  Periphery->>API: patch Secret apps/app
  Note over Periphery: hook debounce, one wave per change
  Periphery->>API: patch Deployment app: restartedAt
  API-->>App: rolling restart into the new Secret
```

### 1. The service account and its Role

Periphery reads, creates and patches the objects it manages, and patches the workloads its hooks restart. A Role per namespace keeps it to the objects it owns.

```yaml title="periphery-rbac.yaml"
apiVersion: v1
kind: ServiceAccount
metadata:
  name: cicada-periphery
  namespace: apps
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: cicada-periphery
  namespace: apps
rules:
  - apiGroups: [""]
    resources: ["secrets", "configmaps"]
    verbs: ["get", "create", "patch"]
  - apiGroups: ["apps"]
    resources: ["deployments", "statefulsets", "daemonsets"]
    verbs: ["patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: cicada-periphery
  namespace: apps
subjects:
  - kind: ServiceAccount
    name: cicada-periphery
    namespace: apps
roleRef:
  kind: Role
  name: cicada-periphery
  apiGroup: rbac.authorization.k8s.io
```

### 2. The onboarding key and the grant

The onboarding key binds to the Periphery rule, so a pod onboards with its token and no key is distributed. Its groups give the device its access, and the **delete after disconnect** window removes the device of a pod that is gone, since every new pod onboards as a new device.

```hcl title="main.tf"
resource "cicada_onboarding_key" "periphery" {
  name                                = "periphery-pods"
  rule_id                             = cicada_trusted_issuer.cluster.rules[0].id
  groups                              = ["apps"]
  device_delete_after_disconnect_secs = 15 * 60
}

resource "cicada_environment" "app" {
  name = "app"
}

resource "cicada_environment" "prod" {
  name   = "prod"
  parent = cicada_environment.app.id
}

resource "cicada_secret" "db_password" {
  name        = "DB_PASSWORD"
  environment = cicada_environment.prod.id
  data        = var.db_password
}

resource "cicada_filesystem" "app_config" {
  name = "app-config"
}

resource "cicada_filesystem_folder" "app_config" {
  filesystem = cicada_filesystem.app_config.id
  files = {
    "config.yaml" = "database: postgres://app:[[DB_PASSWORD]]@db/app\n"
  }
}

resource "cicada_policy" "apps" {
  name         = "apps"
  groups       = ["apps"]
  environments = [cicada_environment.prod.id]
  filesystems  = [cicada_filesystem.app_config.id]
}
```

### 3. The Periphery Deployment

The pod gets a projected token for Cicada's audience, and Periphery reads it from the file at every onboarding, since the kubelet rotates it. The mounts name the Secret and the ConfigMap to write, and the hook the Deployment to roll. Inside a pod the cluster's API, the namespace and the service account's token need no configuration.

```yaml title="periphery.yaml"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: cicada-periphery
  namespace: apps
spec:
  replicas: 1
  selector:
    matchLabels: { app: cicada-periphery }
  template:
    metadata:
      labels: { app: cicada-periphery }
    spec:
      serviceAccountName: cicada-periphery
      containers:
        - name: cperiphery
          image: ghcr.io/moghtech/cicada-periphery:0
          env:
            - name: CICADA_CORE_ADDRESS
              value: https://cicada.example.com
            - name: CICADA_ONBOARDING_TOKEN
              value: file:/var/run/secrets/cicada/token
            - name: CICADA_DEVICE_NAME
              valueFrom: { fieldRef: { fieldPath: metadata.name } }
            # The environment app/prod as the Secret apps/app, one key per secret.
            - name: CICADA_ENVIRONMENTS
              value: "app/prod|kind=kubernetes|secret=app"
            # The files of app-config, interpolated with app/prod, as the ConfigMap apps/app-config.
            - name: CICADA_FILESYSTEMS
              value: "app-config|kind=kubernetes|configmap=app-config|env=app/prod"
            # One rolling restart of the Deployment per change wave over both.
            - name: CICADA_HOOKS
              value: "app/prod,app-config|rollout=deployment/app"
          readinessProbe:
            exec: { command: ["test", "-f", "/run/cperiphery/ready"] }
            periodSeconds: 5
          volumeMounts:
            - name: cicada-token
              mountPath: /var/run/secrets/cicada
              readOnly: true
            - name: keys
              mountPath: /config/keys
      volumes:
        - name: cicada-token
          projected:
            sources:
              - serviceAccountToken:
                  path: token
                  audience: https://cicada.example.com
                  expirationSeconds: 600
        - name: keys
          emptyDir: {}
```

<details>
<summary>Reaching the API from inside and outside the cluster, and what the Role allows</summary>

Inside a pod nothing needs configuring: the API server comes from `KUBERNETES_SERVICE_HOST` / `KUBERNETES_SERVICE_PORT`, the token and CA from the service account mounted into the pod (`/var/run/secrets/kubernetes.io/serviceaccount/`), the token re-read on every request so a rotated projected token is always current, the CA read once at startup, and the namespace from the same mount. The `kubernetes_api`, `kubernetes_token_path`, `kubernetes_ca_path` and `kubernetes_namespace` config fields (`CICADA_KUBERNETES_*`) override each piece, for a Periphery outside the cluster. `kubernetes_namespace` is also the default namespace of every mount and hook that names none with `namespace=`.

The Role of [step 1](#1-the-service-account-and-its-role) is the least Periphery needs: `get`, `create` and `patch` on `secrets` (and on `configmaps`, for [filesystem mounts](./mounts.md#kubernetes-mounts) into one) in the namespaces it writes to, each object read, created when missing and patched when it differs, and `patch` on the workloads its `rollout=` hooks restart.

</details>

### 4. The application

The application reads the Secret and the ConfigMap like any other, and the hook rolls it when they change.

```yaml title="app.yaml"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
  namespace: apps
spec:
  replicas: 2
  selector:
    matchLabels: { app: app }
  template:
    metadata:
      labels: { app: app }
    spec:
      containers:
        - name: app
          image: ghcr.io/example/app
          envFrom:
            - secretRef: { name: app } # DB_PASSWORD, and every other secret app/prod sees
          volumeMounts:
            - name: config
              mountPath: /etc/app
              readOnly: true
      volumes:
        - name: config
          configMap: { name: app-config } # /etc/app/config.yaml, interpolated
```

```bash
kubectl -n apps get secret app -o jsonpath='{.metadata.labels}'          # app.kubernetes.io/managed-by: cicada-periphery
kubectl -n apps get configmap app-config -o jsonpath='{.data.config\.yaml}'
kubectl -n apps rollout history deployment/app                           # one revision per change wave
```

- The device shows on Core's **Devices** page under the pod's name, with its mounts, and is deleted fifteen minutes after its pod is gone. A replaced pod onboards as a new device with the same key, so the `keys` volume need not persist; a persistent volume keeps one device identity across restarts instead.
- The Secret and the ConfigMap are labeled `app.kubernetes.io/managed-by=cicada-periphery` and left in place when Periphery stops, so the pods keep running. A Periphery coming back to objects already holding the current values rolls nothing. The parameters, the refusals (an object that exists without the label, an immutable one) and the size limit are under [Kubernetes Secret mounts](./mounts.md#kubernetes-secret-mounts), [Kubernetes mounts](./mounts.md#kubernetes-mounts) and the [`rollout=` hook](./mounts.md#rollout-restart-a-kubernetes-workload).
- A Role lacking a verb fails the sync, which is retried: fixing the Role takes effect without a restart.

<details>
<summary>A TLS Secret for an Ingress, several namespaces, and typed Secrets</summary>

A filesystem folder holding `tls.crt` and `tls.key` (kept in Cicada, or [synced from git](./filesystems.md#filesystem-providers)) becomes a Secret of type `kubernetes.io/tls`, which an Ingress names directly:

```yaml
env:
  - name: CICADA_FILESYSTEMS
    value: "certs|kind=kubernetes|secret=app-tls|path=example.com|secret_type=kubernetes.io/tls"
```

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app
  namespace: apps
spec:
  tls:
    - hosts: [app.example.com]
      secretName: app-tls
```

- A typed Secret has required keys (`tls.crt` and `tls.key` here, `username` or `password` for `kubernetes.io/basic-auth`, `.dockerconfigjson` for `kubernetes.io/dockerconfigjson`), so the files have to be named accordingly, or the API refuses the write.
- One Periphery can serve several namespaces: name them with `namespace=` on each mount and hook (`app/prod|kind=kubernetes|secret=app|namespace=apps-b`), bind its Role in each of them, or use a ClusterRole for a cluster-wide Periphery.
- Several environments can go into one Secret (`base+app/prod|kind=kubernetes|secret=app`), merged like an env file, the later ones winning.

</details>

## External Secrets Operator

[External Secrets Operator](https://external-secrets.io/) already knows how to read a Vault KV v2 store, and Cicada's Vault API is one. A `SecretStore` logs in with the operator's service account token through Vault's Kubernetes auth path, naming the rule as its role, and each `ExternalSecret` reads secrets by their environment path into a Secret it keeps refreshed. The store needs a policy granting the rule's group the environments it reads.

```hcl title="main.tf"
resource "cicada_policy" "external_secrets" {
  name         = "external-secrets"
  groups       = ["external-secrets"]
  environments = [cicada_environment.prod.id]
}
```

```yaml title="external-secrets.yaml"
apiVersion: v1
kind: ServiceAccount
metadata:
  name: external-secrets
  namespace: apps
---
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata:
  name: cicada
  namespace: apps
spec:
  provider:
    vault:
      server: https://cicada.example.com/vault
      path: secret
      version: v2
      auth:
        kubernetes:
          mountPath: kubernetes
          role: External Secrets # the rule, by name or id
          serviceAccountRef:
            name: external-secrets
            audiences: ["https://cicada.example.com"]
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: app
  namespace: apps
spec:
  refreshInterval: 1m
  secretStoreRef: { name: cicada, kind: SecretStore }
  target: { name: app }
  data:
    # One secret: the path is <environment path>/<name>, the value is its `value` field.
    - secretKey: DB_PASSWORD
      remoteRef: { key: app/prod/DB_PASSWORD, property: value }
  dataFrom:
    # Or the whole environment, as its env file resolves it: every name app/prod sees, inherited and mapped ones included.
    - extract: { key: app/prod }
```

- The operator requests the token for its `serviceAccountRef` with the `audiences` given, in the store's namespace, so the service account lives there and the rule's `sub` names it. A `ClusterSecretStore` names the namespace in the ref instead.
- Cicada issues the operator a batch token for the rule's `token_ttl_secs`, which the operator renews by logging in again; disabling the rule, the issuer or the user refuses it at once.
- `dataFrom.find` lists an environment's names and reads each; `PushSecret` is not supported, since Cicada secrets carry no custom metadata. The path layout, versions and the login are detailed under [Reading Cicada from External Secrets Operator](./ecosystem/vault-api.md#reading-cicada-from-external-secrets-operator).

## Secrets Store CSI driver

The [Secrets Store CSI driver](https://secrets-store-csi-driver.sigs.k8s.io/) with HashiCorp's Vault provider mounts secrets as files into a pod, fetched when the pod starts and refreshed by the driver's rotation poll. The provider logs in with the **pod's own** service account token, so each service account reading a volume gets a rule of its own (or one rule matching the namespace), and a policy granting its group the environments.

```bash
helm upgrade --install csi-secrets-store secrets-store-csi-driver \
  --repo https://kubernetes-sigs.github.io/secrets-store-csi-driver/charts \
  -n kube-system --set enableSecretRotation=true --set rotationPollInterval=1m
helm upgrade --install vault vault --repo https://helm.releases.hashicorp.com \
  -n kube-system --set server.enabled=false --set injector.enabled=false \
  --set csi.enabled=true --set csi.agent.enabled=false
```

```yaml title="csi.yaml"
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata:
  name: cicada
  namespace: apps
spec:
  provider: vault
  parameters:
    vaultAddress: https://cicada.example.com/vault
    roleName: CSI readers # the rule, by name or id
    audience: https://cicada.example.com
    objects: |
      - objectName: db-password
        secretPath: secret/data/app/prod/DB_PASSWORD
        secretKey: value
---
apiVersion: v1
kind: Pod
metadata:
  name: app
  namespace: apps
spec:
  serviceAccountName: app
  containers:
    - name: app
      image: ghcr.io/example/app
      volumeMounts:
        - name: secrets
          mountPath: /mnt/secrets
          readOnly: true
  volumes:
    - name: secrets
      csi:
        driver: secrets-store.csi.k8s.io
        readOnly: true
        volumeAttributes: { secretProviderClass: cicada }
```

- The pod starts once the provider has logged in and written the files: `/mnt/secrets/db-password` holds the value. A change in Cicada reaches the file on the next rotation poll.
- The provider requests the pod's token itself, for the `audience` given, which has to be one of the issuer's `audiences`.
- With the driver's `syncSecret.enabled=true`, a `secretObjects` section of the class also mirrors the files into a Kubernetes Secret, for `envFrom`.
- The Vault chart runs only the CSI provider here (`server.enabled=false`); its agent cache is off, since Cicada's tokens are not renewable leases.

## Periphery as a sidecar, and the loader

An application that reads files rather than Secrets can get them from a Periphery sidecar writing to a tmpfs the two share: an `emptyDir` in memory, so the secrets touch no disk. The sidecar runs as a native init container with `restartPolicy: Always`, so the application starts only once every mount has completed its first sync, and a `process=` hook signals it on changes.

```yaml title="app-with-sidecar.yaml"
spec:
  serviceAccountName: cicada-periphery
  shareProcessNamespace: true # lets the process= hook reach the app's process
  initContainers:
    - name: cperiphery
      image: ghcr.io/moghtech/cicada-periphery:0
      restartPolicy: Always # a sidecar: runs for the pod's lifetime, the app waits for it
      env:
        - name: CICADA_CORE_ADDRESS
          value: https://cicada.example.com
        - name: CICADA_ONBOARDING_TOKEN
          value: file:/var/run/secrets/cicada/token
        - name: CICADA_DEVICE_NAME
          valueFrom: { fieldRef: { fieldPath: metadata.name } }
        - name: CICADA_ENVIRONMENTS
          value: "app/prod|kind=dir|uid=1000" # /run/cicada/app/prod/<SECRET_NAME>
        - name: CICADA_FILESYSTEMS
          value: "app-config|env=app/prod|uid=1000" # /run/cicada/app-config/config.yaml
        - name: CICADA_HOOKS
          value: "*|process=app|signal=HUP"
      startupProbe:
        exec: { command: ["test", "-f", "/run/cperiphery/ready"] }
        periodSeconds: 1
        failureThreshold: 300
      volumeMounts:
        - { name: cicada, mountPath: /run/cicada }
        - { name: cicada-token, mountPath: /var/run/secrets/cicada, readOnly: true }
        - { name: keys, mountPath: /config/keys }
  containers:
    - name: app
      image: ghcr.io/example/app
      securityContext: { runAsUser: 1000 }
      env:
        - name: DB_PASSWORD_FILE
          value: /run/cicada/app/prod/DB_PASSWORD
      volumeMounts:
        - { name: cicada, mountPath: /run/cicada, readOnly: true }
  volumes:
    - name: cicada
      emptyDir: { medium: Memory }
    - name: cicada-token
      projected:
        sources:
          - serviceAccountToken:
              path: token
              audience: https://cicada.example.com
              expirationSeconds: 600
    - name: keys
      emptyDir: {}
```

- An `emptyDir` with `medium: Memory` is a tmpfs, which Periphery uses as it is, without privileges. `uid=` gives the files to the application's user, see [Local file permissions](./mounts.md#local-file-permissions).
- The hooks are the usual ones: `process=` in the shared PID namespace, `http=` against a reload endpoint of the app, or none when the app re-reads its files. A rollout of the Deployment recreates the sidecar with it, which does not loop (see [`rollout=`](./mounts.md#rollout-restart-a-kubernetes-workload)).
- Each pod is a device of its own, deleted after its window like a Periphery Deployment's.

An application that embeds the [loader](./application-loader.md) needs neither: it onboards with the same projected token, loads files and environments straight into memory, and either reloads through its change callbacks or exits on a change and lets the kubelet restart it.

```yaml title="app-with-loader.yaml"
spec:
  serviceAccountName: app
  containers:
    - name: app
      image: ghcr.io/example/app # built with cicada_loader
      env:
        - { name: CICADA_CORE_ADDRESS, value: https://cicada.example.com }
        - { name: CICADA_ONBOARDING_TOKEN, value: file:/var/run/secrets/cicada/token }
        - { name: CICADA_DEVICE_NAME, valueFrom: { fieldRef: { fieldPath: metadata.name } } }
        - { name: CICADA_ENVIRONMENTS, value: app/prod }
        - { name: CICADA_EXIT_ON_CHANGE, value: "true" } # exit 75 on a change: the container restarts into the new configuration
      volumeMounts:
        - { name: cicada-token, mountPath: /var/run/secrets/cicada, readOnly: true }
        - { name: keys, mountPath: /config/keys } # the device key: an emptyDir outlives the container's restarts
  volumes:
    - name: keys
      emptyDir: {}
    - name: cicada-token
      projected:
        sources:
          - serviceAccountToken:
              path: token
              audience: https://cicada.example.com
              expirationSeconds: 600
```

- The loader onboards through the same rule and onboarding key as a Periphery pod, and its device shows the loaded paths as mounts on the device page. With the key on an `emptyDir`, the restarts stay one device; without it each restart onboards a new one.
- A container restarted by its exit code is subject to the kubelet's restart backoff, so the exit is for configuration that changes rarely; frequent changes are better reloaded through `on_change`.

## Running Core in the cluster

Core is a stateless web server over Postgres, so a Deployment with one replica, a Service and an Ingress run it. It keeps the device websockets in memory and pushes changes from the instance that received the write, hence the single replica. The container runs as the non-root user `65532`, which needs to own the keys volume.

```yaml title="core.yaml"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: cicada-core
  namespace: cicada
spec:
  replicas: 1
  strategy: { type: Recreate }
  selector:
    matchLabels: { app: cicada-core }
  template:
    metadata:
      labels: { app: cicada-core }
    spec:
      securityContext: { fsGroup: 65532 }
      containers:
        - name: ccore
          image: ghcr.io/moghtech/cicada-core:0
          ports: [{ containerPort: 9220 }]
          env:
            - { name: CICADA_HOST, value: https://cicada.example.com }
            # In-cluster clients signing their requests reach Core at the Service too.
            - { name: CICADA_EXTRA_HOSTS, value: http://cicada-core.cicada.svc:9220 }
            - name: CICADA_DATABASE_URI
              valueFrom: { secretKeyRef: { name: cicada-database, key: uri } }
            - { name: CICADA_LOCAL_AUTH, value: "true" }
          livenessProbe:
            exec: { command: ["ccore", "--health"] }
            periodSeconds: 10
          volumeMounts:
            - { name: keys, mountPath: /config/keys }
      volumes:
        - name: keys
          persistentVolumeClaim: { claimName: cicada-keys }
---
apiVersion: v1
kind: Service
metadata:
  name: cicada-core
  namespace: cicada
spec:
  selector: { app: cicada-core }
  ports: [{ port: 9220, targetPort: 9220 }]
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: cicada-keys
  namespace: cicada
spec:
  accessModes: [ReadWriteOnce]
  resources: { requests: { storage: 1Gi } }
```

- The [first encryption key](./setup/advanced.mdx#first-encryption-key) is written to the keys volume on the first start; back it up with the database (see [Backup](./setup/backup.md)). Postgres comes from a managed service or an operator, its URI in the `cicada-database` Secret.
- An Ingress terminates TLS for `CICADA_HOST`; the ingress controller's pods are on the cluster's private ranges, which Core's default [trusted proxies](./setup/advanced.mdx#client-ip-and-trusted-proxies) cover, so client IPs in the audit log are the real ones. Pods inside the cluster can use the Service address as their `CICADA_CORE_ADDRESS`, since it is in `CICADA_EXTRA_HOSTS`.
- The rest of the configuration is the same as [elsewhere](./setup/index.mdx): the init admin, [authentication](./setup/authentication.mdx) and the [advanced options](./setup/advanced.mdx) all take `CICADA_*` variables, and `_FILE` forms for values mounted from Secrets.
