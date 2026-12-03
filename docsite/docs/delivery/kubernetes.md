# Kubernetes

Cicada supports multiple ways to distribute configuration and secrets to Kubernetes pods. Cicada Core can be run [inside](../setup/index.mdx#deploy-on-a-kubernetes-cluster) or outside the cluster, and nothing Cicada-specific has to run in the pods.

- [A Periphery Deployment](#periphery-writing-secrets-and-configmaps) can keep Kubernetes **Secrets and ConfigMaps** in sync with Cicada and performs a **rolling restart** on the workloads when there are changes.
- [Periphery can run as a sidecar](#periphery-as-a-sidecar) and deliver files through tmpfs, and restart or signal the workloads when there are changes.
- [Applications can embed the loader](#application-loader) to load directly from the Cicada API.
- Existing cluster tooling such as the [**Secrets Store CSI driver**](#secrets-store-csi-driver) and [**External Secrets Operator**](#external-secrets-operator) read Cicada through its [Vault Compatible API](../integrations/vault-api.md).

Every flow authenticates to Cicada with its own **service account token**. No long-lived Cicada credentials are required.

```mermaid
flowchart LR
  Core["Cicada Core"]
  subgraph Cluster
    P["Periphery Deployment"] -->|writes| PS["Secret / ConfigMap"]
    PS -->|envFrom, volume| App1["app pods"]
    P -.->|rollout restart| App1
    Sidecar["Periphery sidecar"] -->|tmpfs, rollout restart| App2["app pod"]
    Loader["Application loader"] -->|in memory| App3["app pod"]
    CSI["Secrets Store CSI driver"] -->|mounts files| App4["app pod"]
    ESO["External Secrets Operator"] -->|writes| ESOS["Secret"]
    ESOS -->|envFrom, volume| App5["app pods"]
  end
  Core <-->|websocket| P
  Core <-->|websocket| Sidecar
  Core <-->|websocket| Loader
  Core <-->|Vault API| CSI
  Core <-->|Vault API| ESO
```

## Trust the cluster

Each flow requires the cluster to be a Cicada [trusted issuer](../setup/authentication.mdx#trusted-issuers). Cluster service accounts are then matched to rules via their `sub` claim. The `issuer_url` is the `issuer` of the cluster's discovery document:

```bash
kubectl get --raw /.well-known/openid-configuration | jq -r .issuer   # Get the issuer_url
```

:::warning
Secret values end up in Terraform state, so [protect it accordingly](https://developer.hashicorp.com/terraform/language/manage-sensitive-data).
:::

The issuer verifies the cluster's tokens one of three ways: [Discovery](#discovery), [Token review](#token-review), or [Static keys](#static-keys). All methods share the same rule definitions, so they are covered once in [Issuer rules and onboarding](#issuer-rules-and-onboarding) below.

### Discovery

Discovery is the simplest option and works when the cluster publishes its issuer, as managed clusters often do. This method does not use any credentials and follows cluster key rotation with no maintenance.

```hcl title="main.tf"
# Discovery is the default when `keys_source` is left out.
resource "cicada_trusted_issuer" "cluster" {
  name       = "Kubernetes"
  issuer_url = "https://oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE1234567890"
  audiences  = ["https://cicada.example.com"] # the audience the pods request their tokens for
  rules      = local.cluster_rules # See Issuer rules below
}
```

### Token review

Token review asks the cluster itself whether each presented token is valid (`POST /apis/authentication.k8s.io/v1/tokenreviews`) instead of checking a signature, so no keys are stored. Use it when the cluster keeps its keys private.

Cicada posts the reviews one of three ways: [in cluster](#in-cluster), [direct](#direct), or through a [Periphery](#periphery) deployment in the cluster. All use a service account bound to the [reviewer role below](#the-reviewer-role).

#### In cluster

Cicada Core is deployed in the cluster and reviews with its own mounted service account (`review_in_cluster = true`). The kubelet keeps the mounted credential fresh.

```hcl title="main.tf"
resource "cicada_trusted_issuer" "cluster" {
  name              = "Kubernetes"
  issuer_url        = "https://kubernetes.default.svc.cluster.local"
  audiences         = ["https://cicada.example.com"]
  keys_source       = "TokenReview"
  review_in_cluster = true
  rules             = local.cluster_rules # See Issuer rules below
}
```

#### Direct

Cicada posts the reviews to the api server directly, presenting a service account credential as `review_token`. The credential is stored encrypted under the app key, like a login provider's `client_secret`.

```hcl title="main.tf"
resource "cicada_trusted_issuer" "cluster" {
  name         = "Kubernetes"
  issuer_url   = "https://kubernetes.default.svc.cluster.local"
  audiences    = ["https://cicada.example.com"]
  keys_source  = "TokenReview"
  review_url   = "https://10.0.0.1:6443"
  review_ca    = file("${path.module}/cluster-ca.pem")
  review_token = var.reviewer_token
  rules        = local.cluster_rules # See Issuer rules below
}
```

#### Periphery

A Periphery running in the cluster can perform the token reviews with its own service account, named by its device id in `review_device`. This can be used with edge clusters where Cicada Core doesn't have any inbound access.

The review device can accept tokens for all rules of its issuer. Because of this, only an admin can change its public keys, make a recovery key for it, change when Cicada deletes it after a disconnect, or delete it. Its other settings may still be updated with `device:update`. If using a dedicated reviewer Periphery, configure it with `run_without_mounts = true` (`CICADA_RUN_WITHOUT_MOUNTS`) so it stays running to serve the reviews without any configured [mounts](./mounts.md).

```hcl title="main.tf"
resource "cicada_trusted_issuer" "cluster" {
  name          = "Kubernetes"
  issuer_url    = "https://kubernetes.default.svc.cluster.local"
  audiences     = ["https://cicada.example.com"]
  keys_source   = "TokenReview"
  review_device = "dev_01j..."
  rules         = local.cluster_rules # See Issuer rules below
}
```

#### The reviewer role

Whichever service account posts the reviews needs the `system:auth-delegator` cluster role, which only allows asking the cluster whether a token is valid:

```yaml title="token-reviewer.yaml"
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: cicada-token-reviewer
subjects:
  # The account that posts the reviews.
  - kind: ServiceAccount
    name: cicada-periphery
    namespace: apps
roleRef:
  kind: ClusterRole
  name: system:auth-delegator
  apiGroup: rbac.authorization.k8s.io
```

### Static keys

Static keys are the fallback: the key set is stored with the issuer, and has to be updated by hand when the cluster rotates its keys.

```bash
kubectl get --raw /openid/v1/jwks > cluster-jwks.json   # Get the static key set
```

```hcl title="main.tf"
resource "cicada_trusted_issuer" "cluster" {
  name        = "Kubernetes"
  issuer_url  = "https://kubernetes.default.svc.cluster.local"
  audiences   = ["https://cicada.example.com"]
  keys_source = "Static"
  keys        = file("${path.module}/cluster-jwks.json")
  rules       = local.cluster_rules # See Issuer rules below
}
```

### Issuer rules and onboarding

The rules are the same however the issuer verifies the tokens.

```hcl title="main.tf"
locals {
  # The rules are matched to specific tokens by `sub`.
  cluster_rules = [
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
    {
      # Periphery pods bind an onboarding key to this rule, as shown below
      name   = "Periphery"
      claims = [{ claim = "sub", pattern = "system:serviceaccount:apps:cicada-periphery" }]
    },
  ]
}

# Link an onboarding key with the issuer rule
resource "cicada_onboarding_key" "periphery" {
  name = "periphery-pods"
  # Choose the 'Periphery' rule from above
  rule_id = cicada_trusted_issuer.cluster.rules[2].id
  # Onboarded devices get these groups
  groups = ["apps"]

  # A pod's device is deleted 15 minutes after the pod is gone
  device_delete_after_disconnect_secs = 15 * 60
}
```

:::info
`sub` is `system:serviceaccount:<namespace>:<name>`. The namespace and the account name are also available as the nested claims `kubernetes.io.namespace` and `kubernetes.io.serviceaccount.name`, so one rule can match every service account of a namespace. See [Rule matching](../setup/authentication.mdx#rule-matching).
:::

## Cicada with a workload identity

Cicada itself can log in to a provider with the pod's service account instead of holding a static credential. A projected token volume gives the pod a file containing the token, which the provider `jwt_path` points at. Vault accepts the token through its Kubernetes or JWT auth method, another Cicada Core through a [trusted issuer](../setup/authentication.mdx#trusted-issuers), and Keystone through its federated login. See [Credentials](../providers.md#credentials).

```yaml title="Cicada Core deployment, excerpt"
spec:
  serviceAccountName: cicada-core
  containers:
    - name: core
      volumeMounts:
        - name: vault-token
          mountPath: /var/run/secrets/tokens
          readOnly: true
  volumes:
    - name: vault-token
      projected:
        sources:
          - serviceAccountToken:
              path: vault
              audience: vault
              expirationSeconds: 3600
```

```hcl title="main.tf"
resource "cicada_provider" "vault" {
  name     = "vault"
  kind     = "Vault"
  endpoint = "https://vault.example.com"
  # path to  the projected token
  jwt_path = "/var/run/secrets/tokens/vault"
  # the Vault role the login uses
  role = "cicada"

  # auth/kubernetes is default, can also use auth/jwt
  # auth_mount = "auth/kubernetes"
}
```

On the Vault side a Kubernetes auth role binds the service account to a policy, for example:

```sh
vault write auth/kubernetes/role/cicada bound_service_account_names=cicada-core bound_service_account_namespaces=cicada audience=vault policies=cicada ttl=1h
```

A Cicada provider on another Cicada works the same way. The remote Cicada trusts _this_ cluster as an issuer, one of its rules matches `system:serviceaccount:cicada:cicada-core`, and the provider sets `jwt_path` instead of using a credential.

## Periphery writing Secrets and ConfigMaps

One Periphery Deployment manages the Secrets and the ConfigMaps of many applications through the API of the cluster, and keeps them in sync afterward. Each workload gives the files and secrets that it needs from Cicada in its metadata annotations.

```mermaid
sequenceDiagram
  participant Core as Cicada Core
  participant Periphery as Periphery pod
  participant API as Kubernetes API
  participant App as app pods
  API-->>Periphery: new Deployment with annotations (watch)
  Periphery->>Core: fetch the environment
  Periphery->>API: create Secret
  API-->>App: the pods start with the Secret
  Core-->>Periphery: secret changed (websocket push)
  Periphery->>API: patch Secret
  Periphery->>API: roll Deployment
  API-->>App: rolling restart with the updated Secret
```

### 1. Create the service account and Role

Periphery reads the workloads, makes and updates their objects, and restarts the workloads. A Role in one namespace gives Periphery access only to that namespace.

```yaml title="periphery-rbac.yaml"
apiVersion: v1
kind: ServiceAccount
metadata:
  name: cicada-periphery
  namespace: apps
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role # or ClusterRole for 'namespace: *'
metadata:
  name: cicada-periphery
  namespace: apps
rules:
  - apiGroups: [""]
    resources: ["secrets", "configmaps"]
    verbs: ["get", "create", "patch", "delete"]
  - apiGroups: ["apps"]
    resources: ["deployments", "statefulsets", "daemonsets"]
    verbs: ["list", "watch", "patch"]
  # Optional: start the pods that waited for a new object.
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["list", "patch", "delete"]
  - apiGroups: [""]
    resources: ["events"]
    verbs: ["list"]
  # Optional: read the annotations of CronJobs and Jobs.
  - apiGroups: ["batch"]
    resources: ["cronjobs", "jobs"]
    verbs: ["list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding # or ClusterRoleBinding for 'namespace: *'
metadata:
  name: cicada-periphery
  namespace: apps
subjects:
  - kind: ServiceAccount
    name: cicada-periphery
    namespace: apps
roleRef:
  kind: Role # or ClusterRole for 'namespace: *'
  name: cicada-periphery
  apiGroup: rbac.authorization.k8s.io
```

- The rules for the pods and the events are optional. They let Periphery start a pod that waited for a new object immediately. If the pod uses the object as environment variables, Periphery changes an annotation of the pod, and the kubelet starts the pod. If the pod uses the object as a volume, Periphery deletes the pod, and its workload makes a new pod to replace it. Periphery deletes a pod only if its events show that the kubelet could not mount the object. Without the optional rules, the pod waits until the kubelet tries to start it again, which may take some time, as the kubelet tries only at polling intervals.
- The rule for the CronJobs and the Jobs is also optional. Without it, Periphery does not read the annotations of [CronJobs and Jobs](#cronjobs-and-jobs). If you remove the rule, Periphery deletes the objects that only CronJobs and Jobs declare.

#### More than one namespace

`CICADA_KUBERNETES_DISCOVER` can give a list of namespaces (`apps,web`), or `*` for all namespaces.

- For a list, make the Role and the RoleBinding in each namespace of the list. The subject of each RoleBinding is the service account in the namespace of Periphery.
- For `*`, use the example above with `ClusterRole` in place of `Role` (also in `roleRef`) and `ClusterRoleBinding` in place of `RoleBinding`. Remove the `namespace` from the `metadata` of these two. Periphery may then call the Kubernetes APIs for `get`, `create`, `patch`, and `delete` for the Secrets and ConfigMaps of each namespace. It can also `patch` each Deployment, StatefulSet, and DaemonSet of the cluster.

Periphery is ready only after it read the first list of the Deployments, the StatefulSets, and the DaemonSets of each namespace. If the Role cannot list one of them, Periphery stays does not become ready. The log and the refused marker (`/run/cperiphery/refused`) give the cause. Periphery retries until the Role is corrected.

### 2. Create the onboarding key and grants

The onboarding key binds to the Periphery [trusted issuer rule](#trust-the-cluster), so a pod onboards with its service account token. The onboarding key's [groups](../access-control/index.md) must give access to the required environments and filesystem. The **delete after disconnect** window automatically deletes the device of a pod that is replaced, since every pod onboards as a new device.

```hcl title="main.tf"
resource "cicada_onboarding_key" "periphery" {
  name                                = "periphery-pods"
  rule_id                             = cicada_trusted_issuer.cluster.rules[2].id # the "Periphery" rule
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
  roles        = ["reader"]
  environments = [cicada_environment.prod.id]
  filesystems  = [cicada_filesystem.app_config.id]
}
```

### 3. Create the Periphery Deployment

The Periphery pod gets a projected token for Cicada's audience, which Periphery uses [to onboard](../setup/connect-devices.mdx#onboard-with-a-platform-token) as a device. `CICADA_KUBERNETES_DISCOVER` gives the namespaces in which Periphery reads the annotations of the workloads. When running Periphery inside a pod, the cluster's API, the namespace, and the service account's token require no additional configuration.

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
            - name: CICADA_ADDRESS
              value: https://cicada.example.com
            - name: CICADA_ONBOARDING_TOKEN
              value: file:/var/run/secrets/cicada/token
            - name: CICADA_DEVICE_NAME
              valueFrom: { fieldRef: { fieldPath: metadata.name } }
            # Make the Secrets and ConfigMaps that the workloads of this namespace declare.
            - name: CICADA_KUBERNETES_DISCOVER
              value: apps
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

### 4. Deploy the application

Add [mount specs](./mounts.md) as annotations of the Deployment, and use the associated objects in the application `envFrom` and `volumes`. Periphery makes one object for each spec, in the namespace of the Deployment. The pods wait for the objects to be ready before starting up.

```yaml title="app.yaml"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
  namespace: apps
  annotations:
    # The Secret `app`: one key for each secret of app/prod.
    cicada.moghtech.com/environments: "app/prod|secret=app"
    # The ConfigMap `app-config`: one key for each file, with app/prod for the templates.
    cicada.moghtech.com/filesystems: "app-config|configmap=app-config|env=app/prod"
    # Restart this Deployment when the contents of the two objects change.
    cicada.moghtech.com/restart: "true"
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
            - secretRef: { name: app } # eg DB_PASSWORD and every other secret in app/prod
          volumeMounts:
            - name: config
              mountPath: /etc/app
              readOnly: true
      volumes:
        - name: config
          configMap: { name: app-config } # /etc/app/config.yaml, interpolated
```

#### Annotations

The application specifies these metadata annotations, which are created and filled by the Periphery Deployment on the cluster before the application pods start up.

| Annotation                         | Value                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `cicada.moghtech.com/environments` | Environment mount specs, with `;` between two specs. Each spec is one Kubernetes Secret: `app/prod\|secret=app`. Without `secret=`, the Secret name comes from the environments (`app-prod`). With `keys=`, the Secret gets only the secrets that you name: `app/prod\|secret=db\|keys=DB_PASSWORD,DB_USER`. If the environment does not have one of them, Periphery deletes the Secret until the secret is there. A change of a different secret does not change the Secret, and does not restart the workload. Optional [mount options](./mounts.md#kubernetes-secret-mounts): `keys=`, `secret_type=`, `sync=`, and `transport=`. |
| `cicada.moghtech.com/filesystems`  | Filesystem mount specs. Each spec is one Secret (`secret=`) or one ConfigMap (`configmap=`): `app-config\|configmap=app-config\|env=app/prod`. Optional [mount options](./mounts.md#kubernetes-mounts): `remote=`, `env=`, `interpolated=`, `secret_type=`, `sync=`, and `transport=`.                                                                                                                                                                                                                                                                                                                                               |
| `cicada.moghtech.com/restart`      | `"true"`: Periphery restarts this workload each time the contents of its objects change. Optional hook options after `true`: [`debounce=`, `retries=`](./change-hooks.md#common-parameters), and [`timeout=`](./change-hooks.md#rollout-restart-a-kubernetes-workload). Example: `"true\|debounce=30s"`.                                                                                                                                                                                                                                                                                                                             |

- The device shows on Cicada's **Devices** page under the pod's name, with its mounts, and is deleted fifteen minutes after its pod is gone. A replaced pod onboards as a new device, so the `keys` volume does not need to be persisted. A persistent volume keeps one device identity across restarts instead.
- A pod starts only after Periphery creates its required object (Secret or ConfigMap). If Cicada rejects a source, Periphery deletes the object. The events of that pod show the name of the object, and `kubectl -n apps logs deploy/cicada-periphery` shows the cause.
- Periphery deletes objects when they no longer tied to any workload annotation. This occurs when you remove the annotation, when the spec names a different object, or when Periphery cannot read the spec any more. Kubernetes will delete the objects if the workload itself is deleted.
- If workloads shouldn't read the same data, use different namespaces with one Periphery for each. A workload can read all that its namespace's Periphery device has permission to read in Cicada.

#### CronJobs and Jobs

A CronJob or a Job gives its objects in the same annotations in its `metadata`. Periphery then creates the objects before the first Job starts.

```yaml title="report.yaml"
apiVersion: batch/v1
kind: CronJob
metadata:
  name: report
  namespace: apps
  annotations:
    # Declare the Secret `report`: one key for each secret of app/prod.
    cicada.moghtech.com/environments: "app/prod|secret=report"
spec:
  schedule: "0 3 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: Never
          containers:
            - name: report
              image: ghcr.io/example/report
              envFrom:
                - secretRef: { name: report }
```

Periphery keeps the objects of Jobs in sync until the Job is deleted, so set `ttlSecondsAfterFinished`:

```yaml title="migrate.yaml"
apiVersion: batch/v1
kind: Job
metadata:
  name: migrate
  namespace: apps
  annotations:
    # Declare the Secret `migrate`.
    cicada.moghtech.com/environments: "app/prod|secret=migrate"
spec:
  # Kubernetes deletes the Job 10 minutes after it is complete.
  ttlSecondsAfterFinished: 600
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: migrate
          image: ghcr.io/example/migrate
          envFrom:
            - secretRef: { name: migrate }
```

- The Role used by Periphery must have the [rule for the CronJobs and the Jobs](#1-create-the-service-account-and-role).

#### Mounts in the configuration of Periphery

Periphery can also declare [mounts](./mounts.md#kubernetes-secret-mounts) for the Secrets / ConfigMaps in its configuration with `kind=kubernetes`: `CICADA_ENVIRONMENTS: "app/prod|kind=kubernetes|secret=app"` and `CICADA_FILESYSTEMS: "app-config|kind=kubernetes|configmap=app-config|env=app/prod"`. A hook restarts the workloads: `CICADA_HOOKS: "app/prod,app-config|rollout=deployment/app"`. Periphery reads the annotations of Deployments, StatefulSets, DaemonSets, CronJobs, and Jobs only. Use this procedure for an object that these workloads do not declare, for example the TLS Secret of an Ingress.

With `CICADA_KUBERNETES_DISCOVER`, Periphery continues to keep the Secrets and ConfigMaps that the workloads declare, even if it cannot set up any of the mounts in its configuration. Without it, Periphery stops when none of these mounts is in operation. If a mount fails, the ready marker is not written, so the readiness probe shows the pod as not ready. The log and the refused marker give the cause.

See [Kubernetes Secret mounts](./mounts.md#kubernetes-secret-mounts), [Kubernetes mounts](./mounts.md#kubernetes-mounts), and the [`rollout=` hook](./change-hooks.md#rollout-restart-a-kubernetes-workload) for more information.

## Periphery as a sidecar

Any application that reads files for configuration can get them from a Periphery sidecar via a shared tmpfs (an `emptyDir` in memory). The sidecar runs as a native init container with `restartPolicy: Always`, so the application starts only once every mount has completed its first sync, and a [`process=` hook](./change-hooks.md#process-signal-a-process-in-a-shared-pid-namespace) signals it to restart on changes.

```yaml title="app-with-sidecar.yaml"
spec:
  serviceAccountName: cicada-periphery
  shareProcessNamespace: true # lets the process= hook reach the app's process
  initContainers:
    - name: cperiphery
      image: ghcr.io/moghtech/cicada-periphery:0
      restartPolicy: Always # a sidecar: runs for the pod's lifetime, the app waits for it
      env:
        - name: CICADA_ADDRESS
          value: https://cicada.example.com
        - name: CICADA_ONBOARDING_TOKEN
          value: file:/var/run/secrets/cicada/token
        - name: CICADA_DEVICE_NAME
          valueFrom: { fieldRef: { fieldPath: metadata.name } }
        - name: CICADA_ENVIRONMENTS
          value: "app/prod|uid=1000" # /run/cicada/app/prod/<SECRET_NAME>
        - name: CICADA_FILESYSTEMS
          value: "app-config|env=app/prod|uid=1000" # /run/cicada/app-config/config.yaml
        - name: CICADA_HOOKS
          value: "*|process=app|signal=HUP"
      startupProbe:
        exec: { command: ["test", "-f", "/run/cperiphery/ready"] }
        periodSeconds: 1
        failureThreshold: 15
      volumeMounts:
        - { name: cicada, mountPath: /run/cicada }
        - {
            name: cicada-token,
            mountPath: /var/run/secrets/cicada,
            readOnly: true,
          }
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

## Application loader

An application that reads its configuration through the [loader](./application-loader.md) needs nothing else in the pod. It onboards with the same projected token and loads its configuration straight from Cicada into memory. Applications built on `mogh_config` do this with no code by taking `cicada://` paths wherever they accept configuration files, so the pod below runs [Komodo](https://komo.do/) from the same `core.config.toml` as the [Komodo example](../intro.md#loading-komodo-configuration-from-cicada). It will exit on a change for the kubelet to restart with the new configuration.

```yaml title="komodo.yaml"
spec:
  serviceAccountName: komodo
  containers:
    - name: komodo-core
      image: ghcr.io/moghtech/komodo-core:2
      env:
        - {
            # Komodo's config file, kept in Cicada filesystem `komodo` and
            # interpolated with environment `komodo`
            name: KOMODO_CONFIG_PATHS,
            value: cicada://komodo/core.config.toml?env=komodo,
          }
        - { name: CICADA_ADDRESS, value: https://cicada.example.com }
        - {
            # Shut down on a change (Komodo handles SIGTERM) so the container restarts with the new configuration.
            name: CICADA_EXIT_ON_CHANGE,
            value: "true",
          }
        - {
            name: CICADA_ONBOARDING_TOKEN,
            value: file:/var/run/secrets/cicada/token,
          }
        - {
            name: CICADA_DEVICE_NAME,
            valueFrom: { fieldRef: { fieldPath: metadata.name } },
          }
      volumeMounts:
        - {
            name: cicada-token,
            # The service account token is mounted here and used to onboard
            mountPath: /var/run/secrets/cicada,
            readOnly: true,
          }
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

#### Additional notes

- The loader onboards with the same flow and environment variables as a Periphery pod, and its device shows the loaded file and environments as mounts on the device page.
- Applications can also accept `cicada://.env?env=app/prod` in the `CONFIG_PATHS` list to load environments directly as [env file sources](./application-loader.md#environments-as-a-configuration-source).
- With the device key stored in the `keys` volume, the exit-and-restarts keep the same key and the app runs as the same device. If the pod is replaced, it still onboards again as a new device, so keep a **delete after disconnect** window on the onboarding key.

## Secrets Store CSI driver

The [Secrets Store CSI driver](https://secrets-store-csi-driver.sigs.k8s.io/) with HashiCorp's Vault provider mounts secrets as files into a pod. The contents are fetched when the pod starts and refreshed by the driver's rotation poll. The provider logs in with the **pod's own** service account token, so each service account still gets a trusted issuer rule of its own (or a single rule matching the namespace), with each given [groups](../access-control/index.md) to read the required environments.

```hcl title="main.tf"
# The group of the rule `CSI readers` reads the secrets of app/prod.
resource "cicada_policy" "app" {
  name         = "app"
  groups       = ["app"]
  roles        = ["reader"]
  environments = [cicada_environment.prod.id]
}
```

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

#### Additional notes

- The pod starts once the provider has logged in and written the files, at which point `/mnt/secrets/db-password` holds the value. A change in Cicada reaches the file on the next rotation poll.
- The provider logs in once per pod and keeps the token until it expires, so a pod's login is recorded again in the [audit log](../access-control/audit-logs.md) every `token_ttl_secs` of its rule.
- The Vault chart runs only the CSI provider here (`server.enabled=false`). The agent cache is off, since Cicada's tokens are not renewable leases.

## External Secrets Operator

An [External Secrets Operator](https://external-secrets.io/) `SecretStore` logs in with the operator's service account token through the Cicada vault apis's Kubernetes auth path, naming the [trusted issuer rule](#trust-the-cluster) as its role. Each `ExternalSecret` reads secrets by their environment path into a Kubernetes Secret that the operator refreshes every `refreshInterval`. The trusted issuer rule must be given [groups](../access-control/index.md) to read the required environments.

```hcl title="main.tf"
resource "cicada_policy" "external_secrets" {
  name         = "external-secrets"
  groups       = ["external-secrets"]
  roles        = ["reader"]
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

#### Additional notes

- The operator requests the token for its `serviceAccountRef` in the store's namespace, so the service account lives there and match the `sub` claim in the trusted issuer rule. A `ClusterSecretStore` names the namespace in the ref instead.
- Cicada issues the operator a batch token for the rule's `token_ttl_secs`, which the operator renews by logging in again. All logins are recorded in the [audit log](../access-control/audit-logs.md).
- `PushSecret` is not supported, since Cicada secrets carry no custom metadata.
- More details at [Reading Cicada from External Secrets Operator](../integrations/vault-api.md#reading-cicada-from-external-secrets-operator).
