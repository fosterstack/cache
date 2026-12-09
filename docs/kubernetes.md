# Deploying on Kubernetes

FosterStack Cache is a remote build cache server for Gradle and Maven. This
page gives you plain manifests to run it: a Secret, a PersistentVolumeClaim, a
Deployment and a Service. Everyone needs these four manifests. The rest of the
page is optional: read the parts that match your setup.

Copy the four manifest blocks, under the headings Secret, PersistentVolumeClaim,
Deployment and Service below, into one file, `fscache.yaml`, with a line that
holds only `---` between one block and the next. Replace `vX.Y.Z` in the
Deployment with the version you run; the
[releases page](https://github.com/fosterstack/cache/releases) lists the
versions. Then apply the file:

```sh
kubectl apply -f fscache.yaml
```

The manifests name no namespace, so they go into your current namespace, and
the commands on this page run there too. To use another namespace, add
`-n <namespace>` to each `kubectl` command for the cache, this one included.

We test these manifests as written in a test cluster before every
`vX.Y.0` release.

## Read this before you scale

Run exactly one replica. The cache keeps its index in a
[bbolt](https://github.com/etcd-io/bbolt) database, which one process holds
under an exclusive lock. A second pod on the same volume does not share the
cache: it blocks on the lock or fails to start. Two pods on different volumes
give you two half-filled caches.

So the manifests set `replicas: 1`, `strategy: Recreate` and `ReadWriteOnce` on
the volume. Keep `strategy: Recreate` when you copy them: Kubernetes' default is
a rolling update, which starts the new pod while the old one still holds the
lock, and your upgrade stalls.

If the pod is down for a few seconds during a rollout, your builds miss the
cache and run slower. Nothing breaks. To move to a new version, see
[Upgrading](upgrading.md#move-to-another-version).

## Sizing

The [sizing table](docker-deploy.md#sizing) of the Docker guide gives the CPU, memory and disk to plan for. The Deployment
below turns them into pod resources:

```yaml
resources:
  requests:
    cpu: 100m
    memory: 128Mi
  limits:
    memory: 512Mi
```

Requests are what the scheduler reserves, and the memory limit is where the
kernel kills the container. There is no CPU limit on purpose: a limit throttles
the cache during a burst, which is when you need it.

A small node has less to give than its label says, because the kubelet and your
provider's agents take roughly half of a 1 GB node. Plan on 2 GB nodes.

Disk is what matters. The cache cap, set by `FSCACHE_MAX_BYTES`, is the most
data the server keeps. Size the volume about 20% above the cap.

## Secret (credentials)

The server and your in-cluster runners read the same `fscache-auth` Secret, so
there is one credential to rotate.

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: fscache-auth
type: Opaque
stringData:
  username: gradle
  password: CHANGE-ME        # generate: openssl rand -base64 24
```

`stringData` is plain text. Keep a real password in a secrets pipeline such as
sealed-secrets or external-secrets, and do not commit it.

## PersistentVolumeClaim

Size it from your cache cap plus about 20%: the 50Gi below fits the 40 GiB cap
the Deployment sets. See [Sizing](docker-deploy.md#sizing).

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: fscache-data
spec:
  accessModes:
    - ReadWriteOnce
  resources:
    requests:
      storage: 50Gi
  # storageClassName: fast-ssd   # set to taste; omitted = cluster default
```

## Deployment

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: fscache
  labels:
    app.kubernetes.io/name: fscache
spec:
  replicas: 1                     # single-writer bbolt — see above
  strategy:
    type: Recreate                # never two pods on one volume
  selector:
    matchLabels:
      app.kubernetes.io/name: fscache
  template:
    metadata:
      labels:
        app.kubernetes.io/name: fscache
    spec:
      enableServiceLinks: false   # keeps Service variables out of the pod
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532            # makes the PVC writable by the image user
        seccompProfile:
          # Applies the container runtime's default syscall filter. It is
          # required by the restricted Pod Security Standard, and free
          # hardening for a static Go binary that makes no exotic syscalls.
          type: RuntimeDefault
      containers:
        - name: fscache
          image: ghcr.io/fosterstack/cache:vX.Y.Z
          ports:
            - name: http
              containerPort: 8080
          env:
            - name: FSCACHE_DATA_DIR
              value: /data        # required — see "The data directory"
            - name: FSCACHE_MAX_BYTES
              value: "42949672960"   # 40 GiB, under the 50Gi PVC above
            # Credentials come from the fscache-auth Secret above. Both keys
            # must be set or neither; the server refuses to start with one.
            - name: FSCACHE_USERNAME
              valueFrom:
                secretKeyRef:
                  name: fscache-auth
                  key: username
            - name: FSCACHE_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: fscache-auth
                  key: password
            # Optional settings (upload limit, read-only user, entry-size cap): docs/docker-deploy.md#configuration
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          livenessProbe:
            httpGet:
              path: /healthz
              port: http
            initialDelaySeconds: 3
            periodSeconds: 10
          readinessProbe:
            httpGet:
              path: /healthz
              port: http
            periodSeconds: 10
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              memory: 512Mi
          volumeMounts:
            - name: data
              mountPath: /data
      volumes:
        - name: data
          persistentVolumeClaim:
            claimName: fscache-data
```

**`enableServiceLinks: false`.** Kubernetes puts variables for every Service in the namespace into a pod. A Service named `fscache` produces names such as `FSCACHE_SERVICE_HOST`, which the server logs as unknown settings (`fscache: unknown environment variable ignored`). Turning the links off removes them.

**The probes are `httpGet`.** The image has no shell and no `curl`, so an `exec` probe has nothing to run. Point both probes at `/healthz`: any other path is a cache key, and a probe on an absent key gets 404, which fails the probe and counts as a miss.

**`/healthz` is liveness only.** It answers 200 whenever the process is serving. It never reports a full or read-only data directory. So a bad disk never restarts the pod or takes it out of the Service, and a restart would not free a full volume anyway. To hear about disk trouble, alert on `fscache_store_writable == 0`, on `fscache_store_free_bytes` falling below your threshold, and on `rate(fscache_put_errors_total[5m]) > 0`. Builds carry on while the disk is bad. Reads still work, and a failed store is a 500 (or a 413 for an oversized entry) on that one upload.

### Alerting on disk trouble

These are example Prometheus rules, not shipped configuration. The series exist at 0 from the first scrape, so `increase()` and `rate()` work at once.

- **Page:** `fscache_store_writable == 0` for 5 minutes (a read-only mount, wrong permissions or a full disk). The server checks by creating, syncing and deleting one small file in the data directory, at most every 5 seconds while something scrapes. A slow network volume can read 0 while still working, so use `for: 5m`.
- **Warn:** `fscache_store_free_bytes < 10 * 1024^3` for 10 minutes, or less than 10 percent of the volume. This is the free space of the filesystem that holds the data directory (what `df` shows as Avail), so pick the threshold per volume. If the volume hangs completely, this gauge stays at its last value, so it does not replace the page alert above.
- **Warn:** `increase(fscache_put_errors_total{reason=~"no_space|read_only|other"}[10m]) > 0`.
- **Information only:** `reason="too_large"` (oversized outputs are normal) and `reason="client_aborted"` (a build hung up mid-upload).

The server has no readiness signal for disk trouble, so a pod with a bad disk stays in the Service.

### Startup and reconcile

After an unclean shutdown, the server first repairs its index against the cache files on disk (the reconcile), and only then serves. The port is open during that time, but `/healthz` does not answer. On a large store the reconcile can outlast the liveness probe above, which restarts the container after roughly 30 seconds. The server ignores SIGTERM until the reconcile ends. So the kubelet kills it about 30 seconds later, and the next start begins the reconcile again from the beginning. The pod then ends up in `CrashLoopBackOff`.

Add a startup probe under the container, beside `livenessProbe` and `readinessProbe`. It holds the other two probes off until it first succeeds:

    startupProbe:
      httpGet:
        path: /healthz
        port: http
      periodSeconds: 10
      failureThreshold: 60

That allows ten minutes, which is a starting point and not a measurement. To size it, time a reconcile on a copy of your volume. The `duration` on the `fscache: reconciled` log line is the reconcile alone, so allow at least twice that.

Do not use a `tcpSocket` probe or a load-balancer health check here: both report healthy during the reconcile. Clients that connect meanwhile wait up to their read timeout instead of getting connection-refused. Gradle then turns the remote cache off for the rest of the build ([Gradle guide](gradle.md)).

## The data directory

The manifest sets `FSCACHE_DATA_DIR` to `/data`, the same path as the volume mount. Keep it. The image's own default is `./data` under `/home/nonroot`, which is not on your volume. With the read-only root filesystem the pod would not start, and the log would show `{"msg":"fscache: fatal","error":"write shutdown marker: mkdir data: read-only file system"}`. With a writable root filesystem it would start but lose its data on every restart.

## securityContext

We checked each of these settings against the published image:

| Setting | Supported | Why |
|---|---|---|
| `runAsNonRoot: true` | yes | image `User` is the numeric uid `65532`, which the kubelet can verify as nonroot without resolving a name |
| `runAsUser` / `runAsGroup: 65532` | yes | matches the numeric uid and gid the image runs as |
| `fsGroup: 65532` | **required** | a freshly provisioned PVC is `root`-owned; without `fsGroup` the nonroot process cannot create the blob store and the pod crash-loops |
| `readOnlyRootFilesystem: true` | yes | the server writes only inside its data directory — no temp files elsewhere, no `/tmp` use |
| `capabilities: drop: ["ALL"]` | yes | it binds `:8080`, an unprivileged port, so it needs none |
| `allowPrivilegeEscalation: false` | yes | static binary, no setuid anything |
| `seccompProfile: RuntimeDefault` | yes | nothing exotic in the syscall surface |

The deployment uses no `privileged` mode, no host networking and no `hostPath`. It satisfies the `restricted` Pod Security profile.

## Service

```yaml
apiVersion: v1
kind: Service
metadata:
  name: fscache
  labels:
    app.kubernetes.io/name: fscache
spec:
  selector:
    app.kubernetes.io/name: fscache
  ports:
    - name: http
      port: 80
      targetPort: http
```

## In-cluster runners (the common case)

If your CI runners run in this cluster (GitHub Actions Runner Controller,
GitLab runners, Jenkins agents), you need nothing beyond the manifests above:
no load balancer and no ingress. Point the build at the cluster-internal name:

```kotlin
// settings.gradle.kts
// FosterStack Cache — remote Gradle build cache.
// https://github.com/fosterstack/cache
buildCache {
    remote<HttpBuildCache> {
        url = uri("http://fscache.fscache-ns.svc.cluster.local/")
        isAllowInsecureProtocol = true
        isPush = true
        credentials {
            username = System.getenv("FSCACHE_USERNAME")
            password = System.getenv("FSCACHE_PASSWORD")
        }
    }
}
```

Replace `fscache-ns` with the namespace you deployed into. The trailing slash
matters — Gradle appends the cache key directly to the URL.

Gradle requires `isAllowInsecureProtocol = true` for any `http://` URL except the loopback address `127.0.0.1`, cluster-internal URLs included. Here the traffic stays inside the cluster network. If you want TLS on this hop anyway, see [TLS](#tls-in-front-or-in-the-server).

**Give the runner the credentials too.** Without the same Secret in its environment, the server answers 401 and Gradle turns the remote cache off for that build (see the [Gradle guide](gradle.md#5-when-the-password-is-missing-from-the-environment)):

```yaml
# In your runner pod spec / ARC RunnerScaleSet template
spec:
  containers:
    - name: runner
      env:
        - name: FSCACHE_USERNAME
          valueFrom:
            secretKeyRef:
              name: fscache-auth    # same Secret the server uses
              key: username
        - name: FSCACHE_PASSWORD
          valueFrom:
            secretKeyRef:
              name: fscache-auth
              key: password
```

Use `secretKeyRef` as shown. An `envFrom` shortcut would create variables named `username` and `password`, not the `FSCACHE_USERNAME` and `FSCACHE_PASSWORD` that `settings.gradle.kts` reads, and the server would answer 401.

A pod can read a Secret only in its own namespace. If your runners run in a different namespace from the cache, create a Secret there with the same name, username and password. Replace `runners-ns` with your runners' namespace, and `gradle` and `CHANGE-ME` with the username and password in the server's Secret:

```sh
kubectl -n runners-ns create secret generic fscache-auth --from-literal=username='gradle' --from-literal=password='CHANGE-ME'
```

When you change the password, change it in both Secrets. Then restart the cache and your runners, because a pod reads these values only when it starts.

## Reaching it from outside the cluster

### First: a smoke test with nothing exposed

`port-forward` lets you check the pod, its volume, its probes and the credentials without exposing anything. It connects straight to the pod, so it does not test the path through the Service that your runners use:

```sh
kubectl port-forward svc/fscache 8080:80
```

Then, in another terminal:

```sh
# healthz and metrics stay open without credentials:
curl -s localhost:8080/healthz                                   # -> ok
curl -s localhost:8080/metrics | grep fscache_cache

# the cache surface needs the credentials from the fscache-auth Secret:
curl -s -u gradle:CHANGE-ME -X PUT --data-binary 'hello' \
  localhost:8080/testkey123                                      # stores it
curl -s -u gradle:CHANGE-ME localhost:8080/testkey123            # -> hello
curl -s -o /dev/null -w '%{http_code}\n' localhost:8080/testkey123  # -> 401 without them
```

If these work, the server itself is set up correctly. If a runner still cannot reach it, look between the runner and the pod: the Service, a network policy or DNS.

### Service type: LoadBalancer (the recommended external path)

For runners outside the cluster, this is the simplest option. It needs no ingress controller and works on managed Kubernetes:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: fscache-lb
  labels:
    app.kubernetes.io/name: fscache
  annotations:
    # Provider-side TLS termination, DigitalOcean's spelling. Every managed
    # provider has an equivalent annotation; check yours.
    service.beta.kubernetes.io/do-loadbalancer-certificate-id: "<cert-uuid>"
    service.beta.kubernetes.io/do-loadbalancer-protocol: "https"
spec:
  type: LoadBalancer
  selector:
    app.kubernetes.io/name: fscache
  ports:
    - name: https
      port: 443
      targetPort: http
```

This is a public endpoint, so keep Basic Auth on: the `fscache-auth` Secret is already wired into the Deployment. A cache on a public address without it is a store that anyone can write to. A load balancer costs money for as long as it exists.

### If you already operate a routing layer

If your platform already runs a routing layer, use it. You do not need to install one for the cache. With Gateway API:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: fscache
spec:
  parentRefs:
    - name: your-existing-gateway     # whatever your platform already runs
  hostnames:
    - cache.example.com
  rules:
    - backendRefs:
        - name: fscache
          port: 80
```

**Whatever sits in front must pass large bodies.** Cache entries are often tens of megabytes, and most proxies default to 1 MiB, which makes uploads fail silently. Every proxy in the path must allow bodies at least as large as `FSCACHE_MAX_BODY_BYTES` (1 GiB by default).

## TLS: in front, or in the server

You can serve HTTPS in either of two ways.

**TLS in front.** A load balancer, Gateway or ingress ends TLS and forwards plain HTTP to the Service, as in the examples above. The server needs no certificate, and the manifests apply as written.

**TLS in the server.** Set `FSCACHE_TLS_CERT` and `FSCACHE_TLS_KEY` to a PEM certificate file (it may hold the chain) and its private key file. The server then serves HTTPS only, on the same port, with TLS 1.2 as the minimum version, and a plain-HTTP request gets `400`. If only one variable is set, or a file is missing, is not PEM or does not match the key, the server stops at start and names the variable and the path. Each file may be at most 1 MiB.

Put the certificate in a Secret of type `kubernetes.io/tls` and mount it read-only. Both files must be readable by the container's non-root user (UID 65532 in the manifest above). A Secret volume's default file mode lets that user read them.

Create the Secret:

```sh
kubectl create secret tls fscache-server-tls --cert=tls.crt --key=tls.key
```

This is the Deployment above with the TLS entries added: the two variables, `scheme: HTTPS` on both probes (and on a `startupProbe`, if you added one), and the Secret mounted beside the data volume. Apply it in place of the Deployment above:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: fscache
  labels:
    app.kubernetes.io/name: fscache
spec:
  replicas: 1                     # single-writer bbolt — see above
  strategy:
    type: Recreate                # never two pods on one volume
  selector:
    matchLabels:
      app.kubernetes.io/name: fscache
  template:
    metadata:
      labels:
        app.kubernetes.io/name: fscache
    spec:
      enableServiceLinks: false   # keeps Service variables out of the pod
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532            # makes the PVC writable by the image user
        seccompProfile:
          # Applies the container runtime's default syscall filter. It is
          # required by the restricted Pod Security Standard, and free
          # hardening for a static Go binary that makes no exotic syscalls.
          type: RuntimeDefault
      containers:
        - name: fscache
          image: ghcr.io/fosterstack/cache:vX.Y.Z
          ports:
            - name: http
              containerPort: 8080
          env:
            - name: FSCACHE_DATA_DIR
              value: /data        # required — see "The data directory"
            - name: FSCACHE_TLS_CERT
              value: /etc/fscache/tls/tls.crt
            - name: FSCACHE_TLS_KEY
              value: /etc/fscache/tls/tls.key
            - name: FSCACHE_MAX_BYTES
              value: "42949672960"   # 40 GiB, under the 50Gi PVC above
            # Credentials come from the fscache-auth Secret above. Both keys
            # must be set or neither; the server refuses to start with one.
            - name: FSCACHE_USERNAME
              valueFrom:
                secretKeyRef:
                  name: fscache-auth
                  key: username
            - name: FSCACHE_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: fscache-auth
                  key: password
            # Optional settings (upload limit, read-only user, entry-size cap): docs/docker-deploy.md#configuration
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          livenessProbe:
            httpGet:
              path: /healthz
              port: http
              scheme: HTTPS
            initialDelaySeconds: 3
            periodSeconds: 10
          readinessProbe:
            httpGet:
              path: /healthz
              port: http
              scheme: HTTPS
            periodSeconds: 10
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              memory: 512Mi
          volumeMounts:
            - name: data
              mountPath: /data
            - name: tls
              mountPath: /etc/fscache/tls
              readOnly: true
      volumes:
        - name: data
          persistentVolumeClaim:
            claimName: fscache-data
        - name: tls
          secret:
            secretName: fscache-server-tls
```

The certificate must name the host your clients use (for in-cluster runners, the Service's DNS name, such as `fscache.fscache-ns.svc.cluster.local`). A certificate from a private CA must be trusted by the build's JVM. Clients then use an `https://` URL and no longer need `isAllowInsecureProtocol`.

The files are read only at startup. To rotate the certificate, update the Secret and restart the pod (`kubectl rollout restart deploy/fscache`). The startup log line shows `tls` as `enabled` or `disabled`.

If clients cannot connect over TLS, check from the client side:
`openssl s_client -connect HOST:PORT -alpn http/1.1` (shows the certificate
chain, the negotiated version and cipher, and the alert). The server does not
log handshake failures at the default log level.

## Applying these manifests

The four manifests (Secret, PersistentVolumeClaim, Deployment and Service) refer to each other by name, so apply them together as written. If you split them into files:

- `kubectl apply -f <directory>` ignores files that are not `.yaml`/`.yml`/`.json`.
  A manifest saved as `deployment.txt` is silently skipped.
- Multiple documents in one file need `---` separators between them.

## Verify what you're running

To check the image is the one we signed before it goes into a cluster, see [Verify a release](verify-release.md).

To make your cluster require our signature at admission, start from this Kyverno policy (Kyverno is a policy engine for Kubernetes). `release.rsa.pub` is our release public key; [Check the release key](verify-key.md) says how to get it. Put its contents in place of the placeholder line: every line of the file, `BEGIN` and `END` lines included, indented like the placeholder.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-fosterstack-cache-signature
spec:
  validationFailureAction: Enforce
  background: false
  rules:
    - name: verify-signature
      match:
        any:
          - resources:
              kinds: ["Pod"]
      verifyImages:
        - imageReferences:
            - "ghcr.io/fosterstack/cache:*"
            - "ghcr.io/fosterstack/cache@*"
          attestors:
            - entries:
                - keys:
                    publicKeys: |-
                      (the whole of release.rsa.pub)
```
